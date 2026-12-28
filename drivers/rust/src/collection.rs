// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Collection handles: CRUD, find, bulk writes and indexes (rust-driver.md §4, model.yaml).
//!
//! Routing (README §4 rule 3): a single-document write whose filter is exactly
//! [`Filter::id`] goes to `DocumentService` (`Update` / `Replace` / `Upsert` / `Delete`); any
//! other filter becomes an `UPDATE`/`DELETE … LIMIT 1` statement on `QueryService.Execute`.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::{
    Filter,
    builders::{
        IndexKeys, ParamSink, Projection, Sort, SortKey, Update, delete_statement, find_statement,
        index_definition, path_text, update_statement,
    },
    codec::{Document, Value, rdoc},
    cursor::{Cursor, decode_document},
    database::DataContext,
    error::{Error, Result},
    options::{Action, AtomicMode, ImportTarget, OpOptions, option_setters},
    pb::{
        self, BulkWriteRequest, CreateIndexRequest, DeleteRequest, DropIndexRequest, ExecOptions,
        ExecuteRequest, GetRequest, IndexBuildProgressRequest, IndexState as PbIndexState,
        InsertRequest, ListIndexesRequest, ReplaceRequest, UpdateRequest, UpsertRequest,
        bulk_operation, execute_request,
    },
    transport::{Attempt, CallSpec, Failure, MAX_MESSAGE_SIZE, On, OpKind, unary, unary_located},
};

/// Default `RDoc` bytes per `ImportBatch` message of [`Collection::import_documents`] (1 MiB).
const DEFAULT_IMPORT_BATCH_BYTES: u32 = 1 << 20;
/// Largest `batch_bytes` (the 4 MiB per `ImportBatch` of import.proto).
const MAX_IMPORT_BATCH_BYTES: u32 = 4 << 20;

/// A collection handle (no I/O to create; cheap to clone).
#[derive(Clone)]
pub struct Collection {
    pub(crate) ctx: DataContext,
    pub(crate) name: String,
}

impl std::fmt::Debug for Collection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Collection")
            .field("database", &self.ctx.database)
            .field("name", &self.name)
            .finish()
    }
}

/// Result of `insert_one`.
#[derive(Debug, Clone, PartialEq)]
pub struct InsertOneResult {
    /// The `_id` of the document (assigned by the server when absent).
    pub inserted_id: Value,
}

/// Result of `insert_many`.
#[derive(Debug, Clone, PartialEq)]
pub struct InsertManyResult {
    /// The `_id`s in input order.
    pub inserted_ids: Vec<Value>,
}

/// Result of updates and replacements.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct UpdateResult {
    /// Matched documents (a statement reports the documents it wrote).
    pub matched_count: u64,
    /// Modified documents.
    pub modified_count: u64,
    /// The id of an upserted document.
    pub upserted_id: Option<Value>,
}

/// Result of deletes.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DeleteResult {
    /// Deleted documents.
    pub deleted_count: u64,
}

/// One operation of [`Collection::bulk_write`].
#[derive(Debug, Clone)]
pub enum BulkOperation {
    /// Insert a document.
    Insert(Document),
    /// Replace the document `id` (optionally only at revision `if_rev`).
    Replace {
        /// Document id.
        id: Value,
        /// The new document.
        document: Document,
        /// Expected `_rev`.
        if_rev: Option<String>,
    },
    /// Update the document `id`.
    Update {
        /// Document id.
        id: Value,
        /// Operators.
        update: Update,
        /// Expected `_rev`.
        if_rev: Option<String>,
    },
    /// Insert or replace a document by its `_id`.
    Upsert(Document),
    /// Delete the document `id`.
    Delete {
        /// Document id.
        id: Value,
        /// Expected `_rev`.
        if_rev: Option<String>,
    },
}

/// A failed operation of a bulk write.
#[derive(Debug)]
pub struct BulkWriteError {
    /// Position in the request.
    pub index: usize,
    /// The error (catalog-coded).
    pub error: Error,
}

/// Result of [`Collection::bulk_write`]; per-operation failures are in `errors`.
#[derive(Debug, Default)]
pub struct BulkWriteResult {
    /// Inserted documents.
    pub inserted_count: u64,
    /// Matched documents.
    pub matched_count: u64,
    /// Modified documents.
    pub modified_count: u64,
    /// Deleted documents.
    pub deleted_count: u64,
    /// Failed operations.
    pub errors: Vec<BulkWriteError>,
}

/// A hybrid logical clock timestamp: physical nanoseconds since the Unix epoch, then a logical
/// counter.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HlcTimestamp {
    /// Physical component, nanoseconds since the Unix epoch.
    pub wall_nanos: u64,
    /// Logical component.
    pub logical: u32,
}

/// Result of [`Collection::import_documents`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportResult {
    /// Documents imported.
    pub documents: u64,
    /// Bytes of the stored documents (`RDoc`).
    pub bytes: u64,
    /// Commit timestamp of the publish: every document is visible at it and above, none below.
    pub visible_at: HlcTimestamp,
}

/// Build state of an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexState {
    /// Being built.
    Building,
    /// Usable.
    Ready,
    /// The build failed.
    Failed,
    /// Hidden from the planner.
    Hidden,
}

impl IndexState {
    /// Lowercase name (`building`, `ready`, `failed`, `hidden`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Building => "building",
            Self::Ready => "ready",
            Self::Failed => "failed",
            Self::Hidden => "hidden",
        }
    }

    fn of(s: i32) -> Self {
        match PbIndexState::try_from(s) {
            Ok(PbIndexState::Ready) => Self::Ready,
            Ok(PbIndexState::Failed) => Self::Failed,
            Ok(PbIndexState::Hidden) => Self::Hidden,
            _ => Self::Building,
        }
    }
}

/// An index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDescription {
    /// Name.
    pub name: String,
    /// Keys in order.
    pub keys: Vec<SortKey>,
    /// Unique index.
    pub unique: bool,
    /// Build state.
    pub state: IndexState,
    /// Build error, if failed.
    pub error: Option<String>,
}

fn describe(d: &pb::AstCreateIndex, state: i32, error: Option<String>) -> IndexDescription {
    IndexDescription {
        name: d.name.clone(),
        keys: d
            .keys
            .iter()
            .map(|k| SortKey {
                path: k.path.as_ref().map(path_text).unwrap_or_default(),
                descending: k.descending,
            })
            .collect(),
        unique: d.index_type == i32::from(pb::AstIndexType::Unique),
        state: IndexState::of(state),
        error,
    }
}

fn encode_doc(d: &Document) -> Result<pb::Document> {
    Ok(pb::Document {
        rdoc: rdoc::encode(d)?,
    })
}

fn value_proto(v: &Value) -> Result<pb::Value> {
    rdoc::encode_value(v)
        .map(|b| pb::Value { rdoc_value: b })
        .map_err(|e| Error::argument(format!("invalid value: {e}")))
}

fn value_of(v: Option<&pb::Value>) -> Result<Value> {
    match v {
        Some(v) => Ok(rdoc::decode_value(&v.rdoc_value)?),
        None => Ok(Value::Null),
    }
}

impl Collection {
    /// The collection name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The database name.
    #[must_use]
    pub fn database_name(&self) -> &str {
        &self.ctx.database
    }

    fn check(&self) -> Result<()> {
        if self.name.is_empty() {
            return Err(Error::argument("empty collection name"));
        }
        self.ctx.check()
    }

    /// Watches the collection (FR-CDC-001): its committed changes in commit order, from now or
    /// after `options.resume_after`. Needs `change_stream` on the collection.
    ///
    /// # Errors
    /// RGN-1001/1010…1012 (options, filter), RGN-1030 (collection), RGN-1032 (expired token),
    /// RGN-4002; an argument error on a transaction handle.
    pub async fn watch(&self, options: crate::WatchOptions) -> Result<crate::ChangeStream> {
        self.ctx.not_transactional("watch")?;
        self.check()?;
        crate::ChangeStream::open(&self.ctx.exec, &self.ctx.database, &self.name, options).await
    }

    /// Inserts a document.
    pub fn insert_one(&self, document: Document) -> Action<'_, InsertOneResult> {
        Action::new(move |o| async move {
            let mut r = self.insert(vec![document], &o).await?;
            Ok(InsertOneResult {
                inserted_id: r.inserted_ids.pop().unwrap_or(Value::Null),
            })
        })
    }

    /// Inserts documents in order (atomically per request).
    pub fn insert_many(&self, documents: Vec<Document>) -> Action<'_, InsertManyResult> {
        Action::new(move |o| async move {
            if documents.is_empty() {
                return Err(Error::argument("insert_many needs at least one document"));
            }
            self.insert(documents, &o).await
        })
    }

    async fn insert(&self, docs: Vec<Document>, o: &OpOptions) -> Result<InsertManyResult> {
        self.check()?;
        let req = InsertRequest {
            database: self.ctx.database.clone(),
            collection: self.name.clone(),
            documents: docs.iter().map(encode_doc).collect::<Result<_>>()?,
            txn_id: self.ctx.txn_id(),
            options: self.ctx.write_options(o),
        };
        let r = unary!(
            self.ctx.exec,
            self.ctx.spec(OpKind::Write, o),
            document_service_client::DocumentServiceClient,
            insert,
            req
        )?;
        Ok(InsertManyResult {
            inserted_ids: r
                .results
                .iter()
                .map(|w| value_of(w.id.as_ref()))
                .collect::<Result<_>>()?,
        })
    }

    /// The document with `_id = id`, `None` when absent.
    pub fn find_by_id(&self, id: impl Into<Value>) -> Action<'_, Option<Document>> {
        let id = id.into();
        Action::new(move |o| async move {
            self.check()?;
            let req = GetRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(&id)?),
                txn_id: self.ctx.txn_id(),
                consistency: self.ctx.consistency(&o)?,
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Read, &o),
                document_service_client::DocumentServiceClient,
                get,
                req
            )?;
            r.document.as_ref().map(decode_document).transpose()
        })
    }

    /// A query; finish it with [`Find::to_list`], [`Find::first`] or [`Find::cursor`].
    pub fn find(&self, filter: Filter) -> Find<'_> {
        Find {
            coll: self,
            filter,
            sort: None,
            projection: None,
            limit: None,
            skip: None,
            opts: OpOptions::default(),
            error: None,
        }
    }

    /// Updates the first matching document (lowest `_id`).
    pub fn update_one(&self, filter: Filter, update: Update) -> Action<'_, UpdateResult> {
        Action::new(move |o| async move { self.update(filter, update, true, &o).await })
    }

    /// Updates every matching document.
    pub fn update_many(&self, filter: Filter, update: Update) -> Action<'_, UpdateResult> {
        Action::new(move |o| async move { self.update(filter, update, false, &o).await })
    }

    async fn update(
        &self,
        filter: Filter,
        update: Update,
        one: bool,
        o: &OpOptions,
    ) -> Result<UpdateResult> {
        self.check()?;
        filter.check()?;
        let mut sink = ParamSink::new();
        if let (Some(id), true) = (filter.id_value(), one) {
            let req = UpdateRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(id)?),
                operations: update.to_ast(&mut sink)?,
                if_rev: o.if_rev.clone(),
                txn_id: self.ctx.txn_id(),
                options: self.ctx.write_options(o),
                return_document: 0,
                params: sink.params,
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Write, o),
                document_service_client::DocumentServiceClient,
                update,
                req
            )?;
            return Ok(UpdateResult {
                matched_count: u64::from(r.matched),
                modified_count: u64::from(r.modified),
                upserted_id: None,
            });
        }
        if o.if_rev.is_some() {
            return Err(Error::argument("if_rev applies to id filters only"));
        }
        let st = update_statement(&self.name, &filter, &update, one, &mut sink)?;
        let n = self.ctx.execute_write(st, sink, o).await?;
        Ok(UpdateResult {
            matched_count: n,
            modified_count: n,
            upserted_id: None,
        })
    }

    /// Replaces the first matching document; with `upsert(true)` (id filter only) inserts it
    /// when absent.
    pub fn replace_one(&self, filter: Filter, replacement: Document) -> Action<'_, UpdateResult> {
        Action::new(move |o| async move {
            self.check()?;
            filter.check()?;
            let Some(id) = filter.id_value() else {
                if o.upsert {
                    return Err(Error::argument(
                        "an upserting replace_one needs an id filter",
                    ));
                }
                if o.if_rev.is_some() {
                    return Err(Error::argument("if_rev applies to id filters only"));
                }
                let mut s = ParamSink::new();
                let st = update_statement(
                    &self.name,
                    &filter,
                    &Update::replacement(replacement),
                    true,
                    &mut s,
                )?;
                let n = self.ctx.execute_write(st, s, &o).await?;
                return Ok(UpdateResult {
                    matched_count: n,
                    modified_count: n,
                    upserted_id: None,
                });
            };
            if o.upsert {
                let doc = with_id(replacement, id)?;
                let req = UpsertRequest {
                    database: self.ctx.database.clone(),
                    collection: self.name.clone(),
                    document: Some(encode_doc(&doc)?),
                    if_rev: o.if_rev.clone(),
                    txn_id: self.ctx.txn_id(),
                    options: self.ctx.write_options(&o),
                    return_document: 0,
                };
                let r = unary!(
                    self.ctx.exec,
                    self.ctx.spec(OpKind::Write, &o),
                    document_service_client::DocumentServiceClient,
                    upsert,
                    req
                )?;
                return Ok(if r.inserted {
                    UpdateResult {
                        upserted_id: Some(id.clone()),
                        ..UpdateResult::default()
                    }
                } else {
                    UpdateResult {
                        matched_count: 1,
                        modified_count: 1,
                        upserted_id: None,
                    }
                });
            }
            let req = ReplaceRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(id)?),
                document: Some(encode_doc(&replacement)?),
                if_rev: o.if_rev.clone(),
                txn_id: self.ctx.txn_id(),
                options: self.ctx.write_options(&o),
                return_document: 0,
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Write, &o),
                document_service_client::DocumentServiceClient,
                replace,
                req
            )?;
            let m = u64::from(r.matched);
            Ok(UpdateResult {
                matched_count: m,
                modified_count: m,
                upserted_id: None,
            })
        })
    }

    /// Deletes the first matching document (lowest `_id`).
    pub fn delete_one(&self, filter: Filter) -> Action<'_, DeleteResult> {
        Action::new(move |o| async move { self.delete(filter, true, &o).await })
    }

    /// Deletes every matching document.
    pub fn delete_many(&self, filter: Filter) -> Action<'_, DeleteResult> {
        Action::new(move |o| async move { self.delete(filter, false, &o).await })
    }

    async fn delete(&self, f: Filter, one: bool, o: &OpOptions) -> Result<DeleteResult> {
        self.check()?;
        f.check()?;
        if let (Some(id), true) = (f.id_value(), one) {
            let req = DeleteRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(id)?),
                if_rev: o.if_rev.clone(),
                txn_id: self.ctx.txn_id(),
                options: self.ctx.write_options(o),
                return_document: false,
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Write, o),
                document_service_client::DocumentServiceClient,
                delete,
                req
            )?;
            return Ok(DeleteResult {
                deleted_count: u64::from(r.deleted),
            });
        }
        if o.if_rev.is_some() {
            return Err(Error::argument("if_rev applies to id filters only"));
        }
        let mut s = ParamSink::new();
        let st = delete_statement(&self.name, &f, one, &mut s)?;
        Ok(DeleteResult {
            deleted_count: self.ctx.execute_write(st, s, o).await?,
        })
    }

    /// Several writes in one request (`ordered(false)` runs them all); per-operation failures
    /// are reported in the result, except with `atomic(AtomicMode::Atomic)` where any failure
    /// fails the call (transactions.md §6). Inside a transaction the bulk is atomic whatever the
    /// mode, and any failure fails the call.
    pub fn bulk_write(&self, operations: Vec<BulkOperation>) -> Action<'_, BulkWriteResult> {
        Action::new(move |o| async move {
            self.check()?;
            if operations.is_empty() {
                return Err(Error::argument("a bulk write needs at least one operation"));
            }
            if o.chunk_size == Some(0) {
                return Err(Error::argument("chunk_size must be positive"));
            }
            let mut s = ParamSink::new();
            let mut ops = Vec::with_capacity(operations.len());
            for op in &operations {
                use bulk_operation::Op;
                let op = match op {
                    BulkOperation::Insert(d) => Op::Insert(pb::BulkInsert {
                        document: Some(encode_doc(d)?),
                    }),
                    BulkOperation::Upsert(d) => Op::Upsert(pb::BulkUpsert {
                        document: Some(encode_doc(d)?),
                    }),
                    BulkOperation::Replace {
                        id,
                        document,
                        if_rev,
                    } => Op::Replace(pb::BulkReplace {
                        id: Some(value_proto(id)?),
                        document: Some(encode_doc(document)?),
                        if_rev: if_rev.clone(),
                    }),
                    BulkOperation::Update { id, update, if_rev } => Op::Update(pb::BulkUpdate {
                        id: Some(value_proto(id)?),
                        operations: update.to_ast(&mut s)?,
                        if_rev: if_rev.clone(),
                    }),
                    BulkOperation::Delete { id, if_rev } => Op::Delete(pb::BulkDelete {
                        id: Some(value_proto(id)?),
                        if_rev: if_rev.clone(),
                    }),
                };
                ops.push(pb::BulkOperation { op: Some(op) });
            }
            let req = BulkWriteRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                operations: ops,
                ordered: !o.unordered,
                txn_id: self.ctx.txn_id(),
                options: self.ctx.write_options(&o),
                params: s.params,
                // `Auto` stays unset (BULK_ATOMIC_MODE_UNSPECIFIED = AUTO on the server).
                atomic: match o.atomic {
                    AtomicMode::Auto => pb::BulkAtomicMode::Unspecified,
                    AtomicMode::Atomic => pb::BulkAtomicMode::Atomic,
                    AtomicMode::NonAtomic => pb::BulkAtomicMode::NonAtomic,
                }
                .into(),
                chunk_size: o.chunk_size.unwrap_or(0),
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Write, &o),
                document_service_client::DocumentServiceClient,
                bulk_write,
                req
            )?;
            Ok(BulkWriteResult {
                inserted_count: r.inserted,
                matched_count: r.matched,
                modified_count: r.modified,
                deleted_count: r.deleted,
                errors: r
                    .errors
                    .iter()
                    .map(|e| BulkWriteError {
                        index: usize::try_from(e.index).unwrap_or(usize::MAX),
                        error: match &e.error {
                            Some(d) => Error::from_detail(d, e.message.clone()),
                            None => Error::from_transport(tonic::Code::Unknown, e.message.clone()),
                        },
                    })
                    .collect(),
            })
        })
    }

    /// Bulk import fast path (FR-BLK-002, PD-328): streams `documents` to
    /// `ImportService.Import` in batches of at most `batch_bytes` `RDoc` bytes. Nothing is visible
    /// until the end, then every document at once at [`ImportResult::visible_at`]; any error
    /// (including dropping the future) leaves nothing behind.
    ///
    /// Options: `target(ImportTarget)` (`Create`, the default: the collection must not exist
    /// and is created as a plain collection; `ReplaceEmpty`: it exists and is empty and keeps
    /// its options, indexes and validator), `generate_ids(bool)` (default `true`: the server
    /// gives documents without `_id` an id), `skip_validation(bool)` (default `false`),
    /// `batch_bytes(n)` (default 1 MiB, valid 1..=4 MiB, else `Error::Argument` before any
    /// I/O; a document larger than the batch goes alone).
    ///
    /// Never retried (the input is consumed; a failed import leaves nothing, so import again).
    /// The client's operation timeout bounds the whole import: set a longer
    /// [`timeout`](Action::timeout) for long imports. Refused inside a transaction; RGN-1031
    /// (`details["reason"] == "not_empty"`) for a non-empty target, RGN-1005 for a duplicate
    /// `_id` or unique key, RGN-2009 in cluster mode.
    pub fn import_documents<I>(&self, documents: I) -> Action<'_, ImportResult>
    where
        I: IntoIterator<Item = Document>,
        I::IntoIter: Send + 'static,
    {
        let docs: Box<dyn Iterator<Item = Document> + Send> = Box::new(documents.into_iter());
        Action::new(move |o| async move {
            let limit = o.batch_bytes.unwrap_or(DEFAULT_IMPORT_BATCH_BYTES);
            if !(1..=MAX_IMPORT_BATCH_BYTES).contains(&limit) {
                return Err(Error::argument(format!(
                    "batch_bytes must be in 1..={MAX_IMPORT_BATCH_BYTES}"
                )));
            }
            self.ctx.not_transactional("import_documents")?;
            self.check()?;
            let header = pb::ImportHeader {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                target: match o.target {
                    ImportTarget::Create => pb::ImportTarget::Create,
                    ImportTarget::ReplaceEmpty => pb::ImportTarget::ReplaceEmpty,
                }
                .into(),
                spec: None,
                generate_ids: o.generate_ids.unwrap_or(true),
                skip_validation: o.skip_validation,
            };
            let (failed_tx, failed_rx) = tokio::sync::oneshot::channel();
            let failed_rx = Arc::new(tokio::sync::Mutex::new(failed_rx));
            let input =
                SharedInput::new(ImportStream::new(header, docs, limit as usize, failed_tx));
            let r = self
                .ctx
                .exec
                .run(self.ctx.spec(OpKind::NoRetry, &o), |a: Attempt| {
                    let (stream, failed) = (input.clone(), Arc::clone(&failed_rx));
                    async move {
                        // A node that could not be reached read none of the input, so the next
                        // one gets it whole (R9). NoRetry still re-sends once after RGN-4005
                        // (R5), but there the first attempt consumed it.
                        if stream.started() {
                            return Err(Failure::from(Error::coded(
                                crate::codes::SESSION_EXPIRED,
                                false,
                                "the session expired during an import whose input is consumed",
                            )));
                        }
                        let mut failed = failed.lock().await;
                        let mut client =
                            pb::import_service_client::ImportServiceClient::new(a.channel.clone())
                                .max_decoding_message_size(MAX_MESSAGE_SIZE)
                                .max_encoding_message_size(MAX_MESSAGE_SIZE);
                        let call = client.import(a.request(stream));
                        // A document that cannot be encoded fails the import: dropping the call
                        // resets the HTTP/2 stream, which the server treats as a cancel.
                        tokio::select! {
                            biased;
                            Ok(e) = &mut *failed => Err(Failure::from(e)),
                            r = call => r.map_err(Failure::from),
                        }
                    }
                })
                .await?;
            let ts = r.visible_at.unwrap_or_default();
            Ok(ImportResult {
                documents: r.documents,
                bytes: r.bytes,
                visible_at: HlcTimestamp {
                    wall_nanos: ts.wall_ns,
                    logical: ts.logical,
                },
            })
        })
    }

    /// Creates an index and waits until it is built (`unique` option).
    pub fn create_index(&self, name: &str, keys: IndexKeys) -> Action<'_, IndexDescription> {
        let name = name.to_owned();
        Action::new(move |o| async move {
            if name.is_empty() {
                return Err(Error::argument("empty index name"));
            }
            keys.check()?;
            self.ctx.not_transactional("create_index")?;
            self.check()?;
            let def = index_definition(&self.name, &name, &keys, o.unique);
            let req = CreateIndexRequest {
                database: self.ctx.database.clone(),
                definition: Some(def.clone()),
                if_not_exists: false,
            };
            let (r, node) = unary_located!(
                self.ctx.exec,
                self.ctx.spec(OpKind::NoRetry, &o),
                schema_service_client::SchemaServiceClient,
                create_index,
                req
            )?;
            let building = i32::from(PbIndexState::Building);
            let mut state = r.index.as_ref().map_or(building, |i| i.state);
            let info = r.index.unwrap_or_default();
            let mut delay = Duration::from_millis(10);
            while state == building {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_millis(500));
                let preq = IndexBuildProgressRequest {
                    database: self.ctx.database.clone(),
                    collection: self.name.clone(),
                    name: name.clone(),
                };
                // Only the node that builds the index knows that the build failed.
                let spec = CallSpec {
                    on: On::First(&node),
                    ..self.ctx.spec(OpKind::Read, &o)
                };
                state = unary!(
                    self.ctx.exec,
                    spec,
                    schema_service_client::SchemaServiceClient,
                    index_build_progress,
                    preq
                )?
                .state;
            }
            Ok(describe(
                info.definition.as_ref().unwrap_or(&def),
                state,
                info.error,
            ))
        })
    }

    /// Drops an index (`if_exists` option); `true` when dropped.
    pub fn drop_index(&self, name: &str) -> Action<'_, bool> {
        let name = name.to_owned();
        Action::new(move |o| async move {
            if name.is_empty() {
                return Err(Error::argument("empty index name"));
            }
            self.ctx.not_transactional("drop_index")?;
            self.check()?;
            let req = DropIndexRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                name,
                if_exists: o.if_exists,
            };
            Ok(unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::NoRetry, &o),
                schema_service_client::SchemaServiceClient,
                drop_index,
                req
            )?
            .dropped)
        })
    }

    /// The indexes, sorted by name.
    pub fn list_indexes(&self) -> Action<'_, Vec<IndexDescription>> {
        Action::new(move |o| async move {
            self.ctx.not_transactional("list_indexes")?;
            self.check()?;
            let req = ListIndexesRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Read, &o),
                schema_service_client::SchemaServiceClient,
                list_indexes,
                req
            )?;
            let mut out: Vec<IndexDescription> = r
                .indexes
                .iter()
                .map(|i| {
                    describe(
                        &i.definition.clone().unwrap_or_default(),
                        i.state,
                        i.error.clone(),
                    )
                })
                .collect();
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        })
    }
}

/// The replacement with `_id` set to the filter's id (an `_id` that differs is refused).
fn with_id(doc: Document, id: &Value) -> Result<Document> {
    match doc.get("_id") {
        Some(v) if v == id => Ok(doc),
        Some(_) => Err(Error::argument(
            "the replacement's _id differs from the id of the id filter",
        )),
        None => {
            let mut fields = vec![("_id".to_owned(), id.clone())];
            fields.extend(doc.into_fields());
            Ok(Document::try_from_fields(fields)?)
        }
    }
}

/// A find query being built (README §4 rule 6).
#[must_use = "finish the query with to_list, first or cursor"]
pub struct Find<'a> {
    coll: &'a Collection,
    filter: Filter,
    sort: Option<Sort>,
    projection: Option<Projection>,
    limit: Option<i64>,
    skip: Option<i64>,
    opts: OpOptions,
    error: Option<String>,
}

impl std::fmt::Debug for Find<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Find")
            .field("collection", &self.coll.name)
            .field("filter", &self.filter)
            .finish_non_exhaustive()
    }
}

impl Find<'_> {
    option_setters!();

    /// Sort order.
    pub fn sort(mut self, sort: Sort) -> Self {
        self.sort = Some(sort);
        self
    }

    /// At most `n` documents.
    pub fn limit(mut self, n: i64) -> Self {
        if n < 0 {
            self.error
                .get_or_insert_with(|| "limit must not be negative".into());
        }
        self.limit = Some(n);
        self
    }

    /// Skip the first `n` documents.
    pub fn skip(mut self, n: i64) -> Self {
        if n < 0 {
            self.error
                .get_or_insert_with(|| "skip must not be negative".into());
        }
        self.skip = Some(n);
        self
    }

    /// Projection.
    pub fn project(mut self, p: Projection) -> Self {
        self.projection = Some(p);
        self
    }

    fn request(&self, limit: Option<i64>) -> Result<ExecuteRequest> {
        if let Some(e) = &self.error {
            return Err(Error::argument(e.clone()));
        }
        if self.opts.batch_size == Some(0) {
            return Err(Error::argument("batch_size must be positive"));
        }
        if let Some(s) = &self.sort {
            s.check()?;
        }
        if let Some(p) = &self.projection {
            p.check()?;
        }
        self.filter.check()?;
        self.coll.check()?;
        let mut s = ParamSink::new();
        let st = find_statement(
            &self.coll.name,
            &self.filter,
            self.sort.as_ref(),
            self.projection.as_ref(),
            limit,
            self.skip,
            &mut s,
        )?;
        Ok(ExecuteRequest {
            database: self.coll.ctx.database.clone(),
            query: Some(execute_request::Query::Ast(st)),
            params: s.params,
            options: Some(ExecOptions {
                batch_size: self.opts.batch_size,
                consistency: self.coll.ctx.consistency(&self.opts)?,
                ..ExecOptions::default()
            }),
            txn_id: None,
        })
    }

    /// A cursor over the results.
    pub async fn cursor(self) -> Result<Cursor> {
        let req = self.request(self.limit)?;
        Cursor::open(&self.coll.ctx, req, OpKind::Read, &self.opts).await
    }

    /// Every result.
    pub async fn to_list(self) -> Result<Vec<Document>> {
        let mut c = self.cursor().await?;
        let out = c.to_list().await;
        let _ = c.close().await;
        out
    }

    /// The first result, `None` when nothing matches.
    pub async fn first(self) -> Result<Option<Document>> {
        let limit = Some(self.limit.filter(|l| *l < 1).unwrap_or(1));
        let req = self.request(limit)?;
        let mut c = Cursor::open(&self.coll.ctx, req, OpKind::Read, &self.opts).await?;
        let out = c.next().await;
        let _ = c.close().await;
        out
    }
}

/// The request stream of an import: the header, then batches encoded lazily from the input.
struct ImportStream {
    header: Option<pb::ImportRequest>,
    docs: Box<dyn Iterator<Item = Document> + Send>,
    /// An encoded document that did not fit the previous batch.
    carry: Option<Vec<u8>>,
    limit: usize,
    /// Reports an encoding failure to the caller; `None` once it fired.
    failed: Option<tokio::sync::oneshot::Sender<Error>>,
}

impl ImportStream {
    fn new(
        header: pb::ImportHeader,
        docs: Box<dyn Iterator<Item = Document> + Send>,
        limit: usize,
        failed: tokio::sync::oneshot::Sender<Error>,
    ) -> Self {
        Self {
            header: Some(pb::ImportRequest {
                msg: Some(pb::import_request::Msg::Header(header)),
            }),
            docs,
            carry: None,
            limit,
            failed: Some(failed),
        }
    }

    /// The next batch: documents up to `limit` bytes, closed before a document that would
    /// exceed it (a larger document goes alone).
    fn next_batch(&mut self) -> Option<Result<Vec<Vec<u8>>>> {
        let mut batch: Vec<Vec<u8>> = self.carry.take().into_iter().collect();
        let mut size: usize = batch.iter().map(Vec::len).sum();
        for d in self.docs.by_ref() {
            let b = match rdoc::encode(&d) {
                Ok(b) => b,
                Err(e) => return Some(Err(e.into())),
            };
            if !batch.is_empty() && size + b.len() > self.limit {
                self.carry = Some(b);
                break;
            }
            size += b.len();
            batch.push(b);
        }
        (!batch.is_empty()).then_some(Ok(batch))
    }
}

/// The input of an import, handed to one attempt after the other: it is read only when a
/// connection takes the call.
#[derive(Clone)]
struct SharedInput(Arc<Mutex<ImportStream>>);

impl SharedInput {
    fn new(input: ImportStream) -> Self {
        Self(Arc::new(Mutex::new(input)))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ImportStream> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn started(&self) -> bool {
        self.lock().header.is_none()
    }
}

impl tokio_stream::Stream for SharedInput {
    type Item = pb::ImportRequest;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::pin::Pin::new(&mut *self.lock()).poll_next(cx)
    }
}

impl tokio_stream::Stream for ImportStream {
    type Item = pb::ImportRequest;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        use std::task::Poll;
        let this = self.get_mut();
        if let Some(h) = this.header.take() {
            return Poll::Ready(Some(h));
        }
        // After a failure the stream never ends: its end would publish a partial import. It
        // stays pending (no wake-up needed) until the dropped call resets it.
        if this.failed.is_none() {
            return Poll::Pending;
        }
        match this.next_batch() {
            None => Poll::Ready(None),
            Some(Ok(documents)) => Poll::Ready(Some(pb::ImportRequest {
                msg: Some(pb::import_request::Msg::Batch(pb::ImportBatch {
                    documents,
                })),
            })),
            Some(Err(e)) => {
                if let Some(tx) = this.failed.take() {
                    let _ = tx.send(e);
                }
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc;

    fn stream(docs: Vec<Document>, limit: usize) -> ImportStream {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        ImportStream::new(
            pb::ImportHeader::default(),
            Box::new(docs.into_iter()),
            limit,
            tx,
        )
    }

    // FR-BLK-002: batches close before the document that would exceed the limit; a document
    // larger than the limit goes alone; every document is sent once, in order.
    #[test]
    fn import_batches_respect_the_byte_limit() {
        let docs: Vec<Document> = (0..10i64)
            .map(|i| doc! { "_id" => i, "pad" => "x".repeat(usize::try_from(i).unwrap_or(0) * 40) })
            .collect();
        let sizes: Vec<usize> = docs
            .iter()
            .map(|d| rdoc::encode(d).map_or(0, |b| b.len()))
            .collect();
        let limit = 150;
        let mut s = stream(docs, limit);
        let mut seen = Vec::new();
        while let Some(b) = s.next_batch() {
            let b = b.expect("encodable");
            let total: usize = b.iter().map(Vec::len).sum();
            assert_ne!(b.len(), 0);
            assert!(b.len() == 1 || total <= limit, "batch of {total} bytes");
            seen.extend(b.iter().map(Vec::len));
        }
        assert_eq!(seen, sizes);
        assert!(
            sizes.iter().any(|n| *n > limit),
            "the test needs an oversized document"
        );
    }
}

// ---------------------------------------------------------------- counters and revisions
// FR-CNT-001, FR-REV-002, PD-323 (data-model.md §10, §11).

/// One counter read by [`DocumentCounters::get`]; `value` is `None` for a counter never
/// incremented (or deleted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CounterValue {
    /// Counter name.
    pub name: String,
    /// Value.
    pub value: Option<i64>,
}

/// Result of [`Collection::revert`].
#[derive(Debug, Clone, PartialEq)]
pub struct RevertResult {
    /// The new version (a new `_rev`).
    pub document: Document,
    /// The document had been deleted and was inserted again.
    pub inserted: bool,
}

/// The counters of one document ([`Collection::counters`]); every call is one
/// `DocumentService.Counters` request and the document must exist (RGN-1030).
#[derive(Debug, Clone)]
pub struct DocumentCounters {
    coll: Collection,
    id: Value,
}

impl DocumentCounters {
    /// Adds `delta` (negative decrements) to the counter `name`.
    pub fn increment(&self, name: &str, delta: i64) -> Action<'_, ()> {
        let increments = vec![pb::CounterIncrement {
            name: name.to_owned(),
            delta,
        }];
        Action::new(move |o| async move {
            self.call(OpKind::Write, increments, Vec::new(), Vec::new(), &o)
                .await
                .map(drop)
        })
    }

    /// Removes the counter `name` (an absent counter is no error; a later increment restarts
    /// at 0).
    pub fn delete(&self, name: &str) -> Action<'_, ()> {
        let deletes = vec![name.to_owned()];
        Action::new(move |o| async move {
            self.call(OpKind::Write, Vec::new(), Vec::new(), deletes, &o)
                .await
                .map(drop)
        })
    }

    /// The named counters in request order; with no names, every counter in name order.
    pub fn get<I, S>(&self, names: I) -> Action<'_, Vec<CounterValue>>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let names: Vec<String> = names.into_iter().map(Into::into).collect();
        Action::new(move |o| async move {
            let r = self
                .call(OpKind::Read, Vec::new(), names, Vec::new(), &o)
                .await?;
            Ok(r.counters
                .into_iter()
                .map(|c| CounterValue {
                    name: c.name,
                    value: c.value,
                })
                .collect())
        })
    }

    async fn call(
        &self,
        kind: OpKind,
        increments: Vec<pb::CounterIncrement>,
        names: Vec<String>,
        deletes: Vec<String>,
        o: &OpOptions,
    ) -> Result<pb::CountersResponse> {
        let c = &self.coll;
        c.check()?;
        let req = pb::CountersRequest {
            database: c.ctx.database.clone(),
            collection: c.name.clone(),
            id: Some(value_proto(&self.id)?),
            increments,
            names,
            txn_id: c.ctx.txn_id(),
            deletes,
        };
        unary!(
            c.ctx.exec,
            c.ctx.spec(kind, o),
            document_service_client::DocumentServiceClient,
            counters,
            req
        )
    }
}

impl Collection {
    /// The counters handle of the document with `_id = id` (no I/O).
    pub fn counters(&self, id: impl Into<Value>) -> DocumentCounters {
        DocumentCounters {
            coll: self.clone(),
            id: id.into(),
        }
    }

    /// The kept revisions of the document, newest first (the current version is not a
    /// revision); `limit` caps how many.
    pub fn list_revisions(
        &self,
        id: impl Into<Value>,
        limit: Option<u32>,
    ) -> Action<'_, Vec<Document>> {
        let id = id.into();
        Action::new(move |o| async move {
            self.check()?;
            let req = pb::ListRevisionsRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(&id)?),
                limit,
                txn_id: self.ctx.txn_id(),
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Read, &o),
                document_service_client::DocumentServiceClient,
                list_revisions,
                req
            )?;
            r.revisions.iter().map(decode_document).collect()
        })
    }

    /// The revision that had `_rev = rev`, `None` when there is none.
    pub fn get_revision(&self, id: impl Into<Value>, rev: &str) -> Action<'_, Option<Document>> {
        let id = id.into();
        let rev = rev.to_owned();
        Action::new(move |o| async move {
            self.check()?;
            let req = pb::GetRevisionRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(&id)?),
                rev,
                txn_id: self.ctx.txn_id(),
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Read, &o),
                document_service_client::DocumentServiceClient,
                get_revision,
                req
            )?;
            r.revision.as_ref().map(decode_document).transpose()
        })
    }

    /// Writes the revision that had `_rev = rev` back as a new version (RGN-1030 when there is
    /// none); a deleted document is inserted again.
    pub fn revert(&self, id: impl Into<Value>, rev: &str) -> Action<'_, RevertResult> {
        let id = id.into();
        let rev = rev.to_owned();
        Action::new(move |o| async move {
            self.check()?;
            let req = pb::RevertRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                id: Some(value_proto(&id)?),
                rev,
                txn_id: self.ctx.txn_id(),
                options: self.ctx.write_options(&o),
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Write, &o),
                document_service_client::DocumentServiceClient,
                revert,
                req
            )?;
            Ok(RevertResult {
                document: decode_document(&r.document.unwrap_or_default())?,
                inserted: r.inserted,
            })
        })
    }

    /// The newest revision of each deleted document whose revisions are kept (the revision
    /// bin), in `_id` order.
    pub fn list_deleted_revisions(&self) -> Action<'_, Vec<Document>> {
        Action::new(move |o| async move {
            self.check()?;
            let req = pb::ListDeletedRevisionsRequest {
                database: self.ctx.database.clone(),
                collection: self.name.clone(),
                txn_id: self.ctx.txn_id(),
            };
            let r = unary!(
                self.ctx.exec,
                self.ctx.spec(OpKind::Read, &o),
                document_service_client::DocumentServiceClient,
                list_deleted_revisions,
                req
            )?;
            r.documents.iter().map(decode_document).collect()
        })
    }
}
