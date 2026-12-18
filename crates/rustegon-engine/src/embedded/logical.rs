// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Engine side of the logical dump and import (M13a lane BD; FR-BKP-007, PD-067; the dump
//! format and its orchestration belong to lane BG).
//!
//! # Dump: reads at a pinned snapshot
//! A client-side dump through the Query API would be one transaction, bounded by
//! `txn.max_duration` (60 s). The dump instead reads at the timestamp T of a
//! [`PinnedSnapshot`] ([`EmbeddedDb::pin_snapshot`]): T is closed (no transaction can commit at
//! or below it any more, PD-063) and its versions are protected from GC for as long as the
//! snapshot lives. Each batch is a committed-only read at T
//! (`MvccReader::scan_committed`): no transaction, no timestamp-cache entry, no waiting on
//! intents — every intent there belongs to a transaction that commits above T or never — so
//! the dump never blocks writers, is never blocked by them, and can run for hours. Catalog
//! reads at T ([`EmbeddedDb::collections_at`], [`EmbeddedDb::indexes_at`]) give the metadata
//! consistent with the data.
//!
//! # Import
//! [`EmbeddedDb::import_documents`] bulk-loads dumped documents in transactions of bounded size
//! ([`ImportOptions`], below `txn.max_write_keys` / `txn.max_write_bytes`), keeping `_id`,
//! `_createdAt` and `_updatedAt`, regenerating `_rev` from the importing transaction's
//! timestamp, and **without validators** (the dump holds what the source accepted, possibly
//! under an older validator or `moderate`). Existing indexes are maintained, so the order
//! "create collection without validator → import → set validator → build indexes" (PD-067)
//! and any other order both leave consistent indexes. [`EmbeddedDb::prepare_import_target`]
//! refuses a non-empty target unless asked to drop it.
//!
//! # Counters and revisions (dump format v2, PD-340)
//! A dump also reads, at the same T, the counters of a collection
//! ([`EmbeddedDb::scan_counters_at`]: each counter's value, the sum of its operands up to T)
//! and its revisions ([`EmbeddedDb::scan_revisions_at`]: the stored previous versions, the
//! revision bin included). A restore writes them back **raw**: a counter as the base value of
//! its key (later increments merge onto it, so the value is exact), a revision under the
//! timestamp of the `_rev` it carries (so it is addressed as on the source). Invariant kept by
//! [`EmbeddedDb::import_revisions`] and the fast path alike: a revision is older than the
//! current version of its document, otherwise the next replace would file the present before
//! the past and retention would prune the wrong end.

use std::sync::Arc;

use bytes::Bytes;
use rustegon_catalog::{
    CatalogRead, CollectionDescriptor, CollectionSpec, DatabaseDescriptor, Descriptor,
    DescriptorState, IndexDescriptor, IndexState, create_collection, get_collection, get_database,
    get_descriptor, index::ops::list_indexes, keys::ROOT_PARENT_ID, list_names, ops::KvPairs,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    keyspace::{
        COUNTER_SUFFIX, Family, document_counter_key, family_prefix, is_document_key, revision_key,
    },
    limits::validate_user_document,
    rdoc,
};
use rustegon_mvcc::{Timestamp, key::next_logical_key};
use rustegon_storage::merge::MergeOperand;
use rustegon_txn::Txn;

use super::{
    Body, CREATED_AT, EmbeddedDb, ID, LOCAL_SITE_ID, NANOS_PER_MILLI, REV, UPDATED_AT, apply,
    catalog,
    counters::{check_name, counter_name, counter_value},
    decode_rev, doc_key, encode_rev, existing_collection, prefix_end, require_database,
    revisions::{to_doc_ts, version_of},
    version_ts,
};
use crate::embedded::backup::PinnedSnapshot;

/// Field of a counter record ([`EmbeddedDb::scan_counters_at`]): the counter's name.
pub const COUNTER_NAME: &str = "name";
/// Field of a counter record: its value at the snapshot (`int64`).
pub const COUNTER_VALUE: &str = "value";

/// Batch bounds of a [`SnapshotScan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    /// Documents per batch (at least 1).
    pub batch_docs: usize,
    /// A batch ends after the document that reaches this many bytes of `RDoc` (at least one
    /// document per batch).
    pub batch_bytes: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            batch_docs: 1000,
            batch_bytes: 4 << 20,
        }
    }
}

/// What a [`SnapshotScan`] yields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanKind {
    /// The documents of the document span.
    Documents,
    /// The counters of the document span, as `{_id, name, value}` records.
    Counters,
    /// The stored revisions of the revision span.
    Revisions,
}

/// The document whose counters a counter scan is reading: counter keys follow their
/// document's key, possibly in a later batch.
struct CounterOwner {
    key: Vec<u8>,
    doc: Bytes,
    /// The stored `_id`, decoded when the first counter of the document is met.
    id: Option<Value>,
}

/// A streaming scan of one collection at a pinned snapshot ([`EmbeddedDb::scan_at`]); holds
/// the snapshot (and so its GC pin) until dropped. Documents come in key order (hash of `_id`
/// first for hashed collections), each exactly once.
pub struct SnapshotScan {
    db: Arc<EmbeddedDb>,
    snapshot: Arc<PinnedSnapshot>,
    collection: CollectionDescriptor,
    kind: ScanKind,
    /// A document scan met a counter key (the collection has counters at the snapshot).
    saw_counters: bool,
    owner: Option<CounterOwner>,
    /// Where the next batch starts; `None` once the scan is complete.
    next: Option<Vec<u8>>,
    end: Vec<u8>,
    options: ScanOptions,
    returned: u64,
}

impl std::fmt::Debug for SnapshotScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotScan")
            .field("ts", &self.snapshot.ts())
            .field("collection", &self.collection.name)
            .field("returned", &self.returned)
            .field("done", &self.next.is_none())
            .finish_non_exhaustive()
    }
}

impl SnapshotScan {
    /// The collection as it was at the snapshot (options, validator).
    #[must_use]
    pub fn collection(&self) -> &CollectionDescriptor {
        &self.collection
    }

    /// The snapshot timestamp.
    #[must_use]
    pub fn ts(&self) -> Timestamp {
        self.snapshot.ts()
    }

    /// Documents returned so far.
    #[must_use]
    pub fn returned(&self) -> u64 {
        self.returned
    }

    /// Whether this scan of the documents has passed a counter key so far: after the last
    /// batch, whether the collection holds any counter at the snapshot (a dump then reads them
    /// with [`EmbeddedDb::scan_counters_at`]; counters share the document span, so a
    /// collection without any costs no second pass).
    #[must_use]
    pub fn saw_counters(&self) -> bool {
        self.saw_counters
    }

    /// The next batch, `None` at the end.
    ///
    /// # Errors
    /// Storage errors, `RGN-5002` for a stored document that does not decode.
    pub fn next_batch(&mut self) -> Result<Option<Vec<Document>>, Error> {
        // A batch of counter keys only (PD-282) yields no document: read on.
        loop {
            let Some(start) = self.next.take() else {
                return Ok(None);
            };
            if let Some(docs) = self.batch_from(&start)? {
                return Ok(Some(docs));
            }
        }
    }

    /// One read from `start`: `None` when it found no document.
    fn batch_from(&mut self, start: &[u8]) -> Result<Option<Vec<Document>>, Error> {
        let max = self.options.batch_docs.max(1);
        // A cluster snapshot is read at each range's leaseholder (PD-303, ADR-048).
        let rows = if self.db.cluster_snapshot_check(&self.snapshot)? {
            self.db.export_rows(&self.snapshot, start, &self.end, max)?
        } else {
            self.db
                .replica
                .reader()
                .scan_committed(start, &self.end, self.snapshot.ts(), max)?
        };
        let mut docs = Vec::with_capacity(rows.len());
        let mut bytes = 0usize;
        let mut resume = (rows.len() == max).then(|| rows.last().map(|(k, _)| next_logical_key(k)));
        let shard = self.collection.shard_key.shard_hash();
        for (i, (key, value)) in rows.iter().enumerate() {
            // The revision span holds revisions only; the document span also counters.
            let document = self.kind == ScanKind::Revisions || is_document_key(key, shard);
            match (self.kind, document) {
                (ScanKind::Counters, true) => {
                    self.owner = Some(CounterOwner {
                        key: key.clone(),
                        doc: value.clone(),
                        id: None,
                    });
                    continue;
                }
                (ScanKind::Counters, false) => match self.counter(key, value)? {
                    Some(record) => docs.push(record),
                    None => continue,
                },
                (_, true) => docs.push(rdoc::decode(value).map_err(Error::from)?),
                (_, false) => {
                    self.saw_counters = true;
                    continue;
                }
            }
            bytes += value.len();
            if bytes >= self.options.batch_bytes && i + 1 < rows.len() {
                resume = Some(Some(next_logical_key(key)));
                break;
            }
        }
        self.next = resume.flatten();
        self.returned += docs.len() as u64;
        if docs.is_empty() {
            return Ok(None);
        }
        Ok(Some(docs))
    }
}

impl SnapshotScan {
    /// The record `{_id, name, value}` of the counter at `key`, which belongs to the last
    /// document passed; `None` for a counter without its document.
    fn counter(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Document>, Error> {
        let Some(owner) = self
            .owner
            .as_mut()
            .filter(|o| key.starts_with(&o.key) && key.get(o.key.len()) == Some(&COUNTER_SUFFIX))
        else {
            // Cannot happen: a document and its counters are deleted by one transaction, so
            // they are there or gone together at any timestamp. Left out rather than failing
            // every dump of the collection (PD-340).
            tracing::warn!(
                collection = %self.collection.name,
                "logical dump: a counter without its document was skipped"
            );
            return Ok(None);
        };
        if owner.id.is_none() {
            owner.id = rdoc::decode(&owner.doc)
                .map_err(Error::from)?
                .get(ID)
                .cloned();
        }
        let Some(id) = owner.id.clone() else {
            return Err(Error::new(
                ErrorCode::StorageCorruption,
                "stored document without _id",
            ));
        };
        let name = counter_name(owner.key.len(), key)?;
        let value = counter_value(value)?;
        Ok(Some(Document::try_from_fields(vec![
            (ID.to_owned(), id),
            (COUNTER_NAME.to_owned(), Value::String(name)),
            (COUNTER_VALUE.to_owned(), Value::Int64(value)),
        ])?))
    }
}

impl Iterator for SnapshotScan {
    type Item = Result<Vec<Document>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_batch() {
            Ok(Some(batch)) => Some(Ok(batch)),
            Ok(None) => None,
            Err(e) => {
                // A failed scan does not resume past the batch it could not read.
                self.next = None;
                Some(Err(e))
            }
        }
    }
}

/// [`CatalogRead`] at a pinned snapshot: committed-only reads at its timestamp.
/// The catalog as committed at a closed timestamp (also read by change windows, `cdc.rs`).
pub(super) struct SnapshotCatalog<'a> {
    pub(super) db: &'a EmbeddedDb,
    pub(super) ts: Timestamp,
    /// A cluster snapshot: reads go to each range's leaseholder ([`EmbeddedDb::export_rows`]).
    pub(super) cluster: Option<&'a PinnedSnapshot>,
}

impl CatalogRead for SnapshotCatalog<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if let Some(snapshot) = self.cluster {
            let end = next_logical_key(key);
            let rows = self.db.export_rows(snapshot, key, &end, 1)?;
            return Ok(rows
                .into_iter()
                .find(|(k, _)| k.as_slice() == key)
                .map(|(_, v)| v.to_vec()));
        }
        Ok(self
            .db
            .replica
            .reader()
            .get_committed(key, self.ts)?
            .map(|b| b.to_vec()))
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<KvPairs, Error> {
        let Some(end) = prefix_end(prefix) else {
            return Err(Error::new(ErrorCode::Internal, "unbounded catalog scan"));
        };
        let rows = match self.cluster {
            Some(snapshot) => self.db.export_rows(snapshot, prefix, &end, usize::MAX)?,
            None => self
                .db
                .replica
                .reader()
                .scan_committed(prefix, &end, self.ts, usize::MAX)?,
        };
        Ok(rows.into_iter().map(|(k, v)| (k, v.to_vec())).collect())
    }
}

/// Bounds of one import transaction ([`EmbeddedDb::import_documents`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportOptions {
    /// Documents per transaction (at least 1). With `n` indexes a document writes `1 + n` keys
    /// or more (multikey); keep `batch_docs × keys per document` below `txn.max_write_keys`.
    pub batch_docs: usize,
    /// A transaction ends after the document that reaches this many bytes of `RDoc`; keep it
    /// well below `txn.max_write_bytes` (64 MiB) to leave room for index entries.
    pub batch_bytes: usize,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            batch_docs: 500,
            batch_bytes: 8 << 20,
        }
    }
}

/// One counter of a logical dump (dump format v2, PD-340): its value at the dump timestamp.
#[derive(Debug, Clone, PartialEq)]
pub struct DumpedCounter {
    /// `_id` of the counter's document.
    pub id: Value,
    /// Counter name.
    pub name: String,
    /// Value at the dump timestamp.
    pub value: i64,
}

/// Key and value of a dumped counter in `coll`: the counter's **base value**, which later
/// increments merge onto.
pub(super) fn counter_entry(
    coll: &CollectionDescriptor,
    counter: &DumpedCounter,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    check_name(&counter.name)?;
    if matches!(counter.id, Value::Array(_)) {
        return Err(invalid("_id cannot be an array"));
    }
    let key = document_counter_key(&doc_key(coll, &counter.id)?, &counter.name);
    Ok((key, MergeOperand::CounterDelta(counter.value).encode()))
}

/// A dumped revision ready to be stored in a collection.
pub(super) struct RevisionEntry {
    pub(super) key: Vec<u8>,
    /// The revision as it was stored (`_rev`, `_createdAt`, `_updatedAt` included).
    pub(super) bytes: Vec<u8>,
    pub(super) id: Value,
    /// The version timestamp, from its `_rev`.
    pub(super) ts: Timestamp,
}

/// Checks a dumped revision (the fields of a dumped document, plus the `_rev` it is filed
/// under) and gives its key in `coll`.
pub(super) fn revision_entry(
    coll: &CollectionDescriptor,
    doc: &Document,
) -> Result<RevisionEntry, Error> {
    let ts = match doc.get(REV) {
        Some(Value::String(rev)) => decode_rev(rev).map(|(ts, _)| ts),
        _ => None,
    }
    .ok_or_else(|| invalid("a dumped revision has no valid _rev"))?;
    let id = Imported::from_dump(doc.clone())?.id;
    Ok(RevisionEntry {
        key: revision_key(coll.database_id, coll.id, &id, to_doc_ts(ts))?,
        bytes: rdoc::encode(doc)?,
        id,
        ts,
    })
}

/// `RGN-1001` for a dumped revision that is not older than the version it would precede
/// (module docs).
pub(super) fn future_revision() -> Error {
    invalid(
        "a dumped revision is not older than the restored version of its document: the clock \
         of this server is behind the clock of the dump's source",
    )
    .with_detail("reason", "revision_from_the_future")
}

/// What [`EmbeddedDb::import_documents`] loaded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportOutcome {
    /// Documents written.
    pub documents: u64,
    /// Transactions committed.
    pub transactions: u64,
}

impl EmbeddedDb {
    /// A streaming scan of `database.collection` at `snapshot` (module docs, PD-067), not
    /// bounded by `txn.max_duration`. The collection is resolved at the snapshot: one created
    /// later is missing, one dropped later is still there.
    ///
    /// # Errors
    /// `RGN-1030` if the database or the collection did not exist at the snapshot; storage
    /// errors.
    pub fn scan_at(
        self: &Arc<Self>,
        snapshot: &Arc<PinnedSnapshot>,
        database: &str,
        collection: &str,
        options: ScanOptions,
    ) -> Result<SnapshotScan, Error> {
        self.scan_kind_at(snapshot, database, collection, options, ScanKind::Documents)
    }

    fn scan_kind_at(
        self: &Arc<Self>,
        snapshot: &Arc<PinnedSnapshot>,
        database: &str,
        collection: &str,
        options: ScanOptions,
        kind: ScanKind,
    ) -> Result<SnapshotScan, Error> {
        // In cluster mode a plain snapshot's GC pin protects only this node and this node's
        // engine may lack ranges: only a cluster snapshot (protected timestamp, reads at each
        // range's leaseholder) is read (PD-303, ADR-048).
        if self.is_cluster() && snapshot.protection.is_none() {
            return Err(super::cluster::refused(
                "a logical dump without a cluster snapshot",
            ));
        }
        let reader = SnapshotCatalog {
            db: self,
            ts: snapshot.ts(),
            cluster: snapshot.protection.is_some().then_some(snapshot),
        };
        let db = get_database(&reader, database)?.ok_or_else(|| missing("database", database))?;
        let coll = get_collection(&reader, db.id, collection)?
            .ok_or_else(|| missing("collection", collection))?;
        let family = match kind {
            ScanKind::Documents | ScanKind::Counters => Family::Document,
            ScanKind::Revisions => Family::Revision,
        };
        let start = family_prefix(coll.database_id, coll.id, family);
        let end = prefix_end(&start)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "collection span without end"))?;
        Ok(SnapshotScan {
            db: Arc::clone(self),
            snapshot: Arc::clone(snapshot),
            collection: coll,
            kind,
            saw_counters: false,
            owner: None,
            next: Some(start),
            end,
            options,
            returned: 0,
        })
    }

    /// A streaming scan of the counters of `database.collection` at `snapshot` (dump format
    /// v2, PD-340), in document-key then name order: one record
    /// `{_id, name:` [`COUNTER_NAME`]`, value:` [`COUNTER_VALUE`]`}` per counter, the value
    /// being the sum of its increments up to the snapshot. It reads the document span again;
    /// [`SnapshotScan::saw_counters`] of the document scan tells whether that is needed.
    ///
    /// # Errors
    /// As [`EmbeddedDb::scan_at`]; a batch fails with `RGN-1009` at a counter whose value is
    /// outside int64.
    pub fn scan_counters_at(
        self: &Arc<Self>,
        snapshot: &Arc<PinnedSnapshot>,
        database: &str,
        collection: &str,
        options: ScanOptions,
    ) -> Result<SnapshotScan, Error> {
        self.scan_kind_at(snapshot, database, collection, options, ScanKind::Counters)
    }

    /// A streaming scan of the stored revisions of `database.collection` at `snapshot` (dump
    /// format v2, PD-340): every previous version kept at the snapshot, of live and of deleted
    /// documents, in `_id` order and newest first within a document.
    ///
    /// # Errors
    /// As [`EmbeddedDb::scan_at`].
    pub fn scan_revisions_at(
        self: &Arc<Self>,
        snapshot: &Arc<PinnedSnapshot>,
        database: &str,
        collection: &str,
        options: ScanOptions,
    ) -> Result<SnapshotScan, Error> {
        self.scan_kind_at(snapshot, database, collection, options, ScanKind::Revisions)
    }

    /// The public databases at `snapshot`, in name order.
    ///
    /// # Errors
    /// Storage errors, corrupt catalog entries.
    pub fn databases_at(
        &self,
        snapshot: &PinnedSnapshot,
    ) -> Result<Vec<DatabaseDescriptor>, Error> {
        let reader = SnapshotCatalog {
            db: self,
            ts: snapshot.ts(),
            cluster: snapshot.protection.is_some().then_some(snapshot),
        };
        let mut out = Vec::new();
        for (_, id) in list_names(&reader, ROOT_PARENT_ID)? {
            if let Some(Descriptor::Database(d)) = get_descriptor(&reader, id)?
                && d.state == DescriptorState::Public
            {
                out.push(d);
            }
        }
        Ok(out)
    }

    /// The public collections of `database` at `snapshot` (with their options and
    /// validators), in name order.
    ///
    /// # Errors
    /// `RGN-1030` if the database did not exist at the snapshot; storage errors.
    pub fn collections_at(
        &self,
        snapshot: &PinnedSnapshot,
        database: &str,
    ) -> Result<Vec<CollectionDescriptor>, Error> {
        let reader = SnapshotCatalog {
            db: self,
            ts: snapshot.ts(),
            cluster: snapshot.protection.is_some().then_some(snapshot),
        };
        let db = get_database(&reader, database)?.ok_or_else(|| missing("database", database))?;
        let mut out = Vec::new();
        for (_, id) in list_names(&reader, db.id)? {
            if let Some(Descriptor::Collection(c)) = get_descriptor(&reader, id)?
                && c.state == DescriptorState::Public
            {
                out.push(c);
            }
        }
        Ok(out)
    }

    /// The public indexes of `database.collection` at `snapshot` (the definitions a dump
    /// records; builds in progress at the snapshot are left out, they rebuild nothing a restore
    /// needs).
    ///
    /// # Errors
    /// `RGN-1030` if the database or collection did not exist at the snapshot; storage errors.
    pub fn indexes_at(
        &self,
        snapshot: &PinnedSnapshot,
        database: &str,
        collection: &str,
    ) -> Result<Vec<IndexDescriptor>, Error> {
        let reader = SnapshotCatalog {
            db: self,
            ts: snapshot.ts(),
            cluster: snapshot.protection.is_some().then_some(snapshot),
        };
        let db = get_database(&reader, database)?.ok_or_else(|| missing("database", database))?;
        let coll = get_collection(&reader, db.id, collection)?
            .ok_or_else(|| missing("collection", collection))?;
        Ok(list_indexes(&reader, coll.id)?
            .into_iter()
            .filter(|d| d.state == IndexState::Public)
            .collect())
    }

    /// Prepares the target of an import (PD-067): creates `database.<spec.name>` from `spec`
    /// (pass it without validator; set it after the import with
    /// [`EmbeddedDb::set_collection_options`]). An existing **empty** collection is used as it
    /// is; an existing non-empty one is refused unless `drop_existing`, which drops it (data
    /// and indexes, `DROP COLLECTION`) and creates it anew. The database must exist
    /// ([`EmbeddedDb::create_database`]).
    ///
    /// # Errors
    /// `RGN-1031` for a non-empty target without `drop_existing`, `RGN-1030` for a missing
    /// database, `RGN-1001` for an invalid spec, transaction errors.
    pub fn prepare_import_target(
        &self,
        database: &str,
        spec: &CollectionSpec,
        drop_existing: bool,
    ) -> Result<CollectionDescriptor, Error> {
        let name = spec.name.as_str();
        if let Some(existing) = self.collection(database, name)? {
            let empty = self.run(|txn| collection_is_empty(txn, &existing))?;
            if !drop_existing {
                if empty {
                    return Ok(existing);
                }
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!(
                        "collection {database}.{name} exists and is not empty; drop it first or \
                         ask the import to drop it"
                    ),
                )
                .with_detail("kind", "collection"));
            }
            self.drop_collection(database, name)?;
        }
        self.run(|txn| {
            let db = req!(catalog(txn, |r| require_database(r, database))?);
            let created = req!(catalog(txn, |r| create_collection(r, &db, spec.clone()))?);
            apply(txn, &created.mutations)?;
            Ok(Ok(created.descriptor))
        })
    }

    /// Bulk-loads dumped documents into the existing collection `database.collection` (module
    /// docs): transactions of at most `options` size, each retried on conflicts like every
    /// embedded call. Every document must carry `_id`; `_createdAt` / `_updatedAt` are kept
    /// when present (`datetime`) and set to the import time otherwise; `_rev` is regenerated;
    /// `_conflict` and `_origin` are refused like in any write. Validators are not applied;
    /// indexes are maintained.
    ///
    /// Not atomic as a whole: on error, the transactions committed before it stay (the
    /// outcome so far is in the error's details `imported`); the import of a dump is restarted
    /// from an emptied target.
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), `RGN-1001` (a document without `_id`, an
    /// array `_id`, a system field of the wrong type), `RGN-1004` (other server-maintained
    /// fields), `RGN-1005` (an `_id` present twice or already stored; unique index violation),
    /// document limits, transaction errors.
    pub fn import_documents(
        &self,
        database: &str,
        collection: &str,
        docs: impl IntoIterator<Item = Document>,
        options: &ImportOptions,
    ) -> Result<ImportOutcome, Error> {
        let Some(coll) = self.collection(database, collection)? else {
            return Err(missing("collection", collection));
        };
        let max_docs = options.batch_docs.max(1);
        let mut outcome = ImportOutcome::default();
        let mut batch: Vec<Imported> = Vec::with_capacity(max_docs);
        let mut bytes = 0usize;
        for doc in docs {
            let imported = Imported::from_dump(doc).map_err(|e| with_progress(e, outcome))?;
            bytes += imported.approx_bytes;
            batch.push(imported);
            if batch.len() >= max_docs || bytes >= options.batch_bytes {
                self.import_batch(database, &coll, &batch)
                    .map_err(|e| with_progress(e, outcome))?;
                outcome.documents += batch.len() as u64;
                outcome.transactions += 1;
                batch.clear();
                bytes = 0;
            }
        }
        if !batch.is_empty() {
            self.import_batch(database, &coll, &batch)
                .map_err(|e| with_progress(e, outcome))?;
            outcome.documents += batch.len() as u64;
            outcome.transactions += 1;
        }
        Ok(outcome)
    }

    /// Writes dumped counters into the existing collection `database.collection` in one
    /// transaction (the restore path where the bulk import fast path is refused; dump format
    /// v2, PD-340): each as the base value of its key, replacing whatever the counter held, so
    /// it reads exactly `value` and later increments add to it. The documents are not read:
    /// the dump holds the counters of its own documents.
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), `RGN-1001` (a name that is empty or too
    /// long, an array `_id`), transaction errors.
    pub fn import_counters(
        &self,
        database: &str,
        collection: &str,
        counters: &[DumpedCounter],
    ) -> Result<(), Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing("collection", collection)));
            };
            for counter in counters {
                let (key, value) = req!(counter_entry(&coll, counter));
                txn.put(&key, value)?;
            }
            Ok(Ok(()))
        })
    }

    /// Writes dumped revisions into the existing collection `database.collection` in one
    /// transaction (the restore path where the bulk import fast path is refused; dump format
    /// v2, PD-340): each as stored, under the timestamp of its `_rev`. No retention is applied
    /// (it applies at the next write of the document and in the prune pass), and the
    /// collection's revision option need not be on yet.
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), `RGN-1001` (no `_id` or `_rev`, a system
    /// field of the wrong type; a revision not older than the current version of its document,
    /// or than this transaction when the document is deleted: `reason`
    /// `revision_from_the_future`), document limits, transaction errors.
    pub fn import_revisions(
        &self,
        database: &str,
        collection: &str,
        revisions: &[Document],
    ) -> Result<(), Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing("collection", collection)));
            };
            let now = txn.read_ts();
            for doc in revisions {
                let entry = req!(revision_entry(&coll, doc));
                // Read raw: the collection's TTL is not restored yet, and an expired
                // document's version bounds its revisions all the same.
                let current = match txn.get(&req!(doc_key(&coll, &entry.id)))? {
                    Some(bytes) => {
                        req!(version_of(&req!(rdoc::decode(&bytes).map_err(Error::from))))
                    }
                    None => now,
                };
                if entry.ts >= current {
                    return Ok(Err(future_revision()));
                }
                txn.put(&entry.key, entry.bytes)?;
            }
            Ok(Ok(()))
        })
    }

    /// One import transaction.
    fn import_batch(
        &self,
        database: &str,
        coll: &CollectionDescriptor,
        batch: &[Imported],
    ) -> Result<(), Error> {
        self.run(|txn| {
            // The collection may have been dropped (or re-created) since it was resolved.
            let Some(current) = req!(existing_collection(txn, database, &coll.name)?) else {
                return Ok(Err(missing("collection", &coll.name)));
            };
            if current.id != coll.id {
                return Ok(Err(missing("collection", &coll.name)));
            }
            for doc in batch {
                let key = req!(doc_key(&current, &doc.id));
                if txn.get(&key)?.is_some() {
                    return Ok(Err(Error::new(
                        ErrorCode::DuplicateKey,
                        format!("_id already exists in {}", current.name),
                    )));
                }
                let ts = version_ts(txn);
                let (stored, encoded) = req!(doc.encode(ts));
                req!(self.write_indexes(txn, &current, &doc.id, None, Some(&stored))?);
                // The expiry index too, as every write maintains it: without its entry a
                // document of a collection with TTL would be hidden but never swept (PD-306).
                req!(super::ttl::write_expiry(
                    txn,
                    &current,
                    &doc.id,
                    None,
                    Some(&stored)
                )?);
                txn.put(&key, encoded)?;
            }
            Ok(Ok(()))
        })
    }
}

/// A dumped document split into what the import keeps and what it regenerates (also the
/// fast path's `keep_timestamps` mode, `embedded/import.rs`).
pub(super) struct Imported {
    pub(super) id: Value,
    /// The user fields (system fields removed), checked by `validate_user_document`.
    user: Document,
    created: Option<Value>,
    updated: Option<Value>,
    approx_bytes: usize,
}

impl Imported {
    pub(super) fn from_dump(mut doc: Document) -> Result<Self, Error> {
        let id = doc
            .get(ID)
            .cloned()
            .ok_or_else(|| invalid("a dumped document has no _id"))?;
        if matches!(id, Value::Array(_)) {
            return Err(invalid("_id cannot be an array"));
        }
        let created = doc.remove(CREATED_AT);
        let updated = doc.remove(UPDATED_AT);
        // Regenerated: a revision names a write of this store (data-model.md §9).
        doc.remove(REV);
        for v in [&created, &updated].into_iter().flatten() {
            if !matches!(v, Value::DateTime(_)) {
                return Err(invalid("_createdAt and _updatedAt must be datetime values"));
            }
        }
        validate_user_document(&doc)?;
        let approx_bytes = rdoc::encode(&doc)?.len();
        Ok(Self {
            id,
            user: doc,
            created,
            updated,
            approx_bytes,
        })
    }

    /// The stored document (`_id` first, the user fields, `_rev`, `_createdAt`, `_updatedAt`,
    /// as every write stores it) and its encoding.
    pub(super) fn encode(&self, ts: Timestamp) -> Result<(Document, Vec<u8>), Error> {
        let millis = i64::try_from(ts.wall / NANOS_PER_MILLI).unwrap_or(i64::MAX);
        let now = Value::DateTime(millis);
        let mut fields = Vec::with_capacity(self.user.len() + 4);
        fields.push((ID.to_owned(), self.id.clone()));
        fields.extend(
            self.user
                .iter()
                .filter(|(n, _)| *n != ID)
                .map(|(n, v)| (n.to_owned(), v.clone())),
        );
        fields.push((REV.to_owned(), Value::String(encode_rev(ts, LOCAL_SITE_ID))));
        fields.push((
            CREATED_AT.to_owned(),
            self.created.clone().unwrap_or_else(|| now.clone()),
        ));
        fields.push((UPDATED_AT.to_owned(), self.updated.clone().unwrap_or(now)));
        let stored = Document::try_from_fields(fields)?;
        let bytes = rdoc::encode(&stored)?;
        Ok((stored, bytes))
    }
}

/// Whether the collection holds no document (a one-key read of its document span).
pub(super) fn collection_is_empty(txn: &mut Txn, coll: &CollectionDescriptor) -> Body<bool> {
    let start = family_prefix(coll.database_id, coll.id, Family::Document);
    let Some(end) = prefix_end(&start) else {
        return Ok(Err(Error::new(
            ErrorCode::Internal,
            "document span without end",
        )));
    };
    Ok(Ok(txn.scan(&start, &end, 1)?.is_empty()))
}

fn missing(kind: &str, name: &str) -> Error {
    Error::new(ErrorCode::NotFound, format!("{kind} {name} not found")).with_detail("kind", kind)
}

fn invalid(msg: &str) -> Error {
    Error::new(ErrorCode::InvalidArgument, msg)
}

/// Adds how much was imported before `e` to its details.
fn with_progress(e: Error, outcome: ImportOutcome) -> Error {
    e.with_detail("imported", outcome.documents.to_string())
}
