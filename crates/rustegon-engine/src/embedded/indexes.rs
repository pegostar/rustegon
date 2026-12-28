// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Secondary indexes in the embedded test API (M3; FR-IDX-001/002/003, indexing.md §3–§5).
//!
//! - Every document write (`insert`, `replace`, `delete`) maintains the collection's
//!   non-dropping indexes in the same transaction ([`EmbeddedDb::write_indexes`], called by the
//!   write paths of the parent module).
//! - [`EmbeddedDb::create_index`] runs the **online build job** of `rustegon_index::build`: one
//!   DDL transaction creates the descriptor (`DeleteOnly`) and the job record, then the job's
//!   steps — each its own transaction, so concurrent writers interleave — walk `WriteOnly →
//!   Backfilling` (batches with a persisted checkpoint) `→ Validating → Public`. The embedded
//!   API drives the job synchronously to its end and ignores throttling pauses (it has no
//!   timer; a server driver waits them on its clock). A failed build (`RGN-1022` unique
//!   violation, `RGN-1025` / `RGN-1008` from existing data) leaves the index `Dropping`, cleans
//!   its span and returns the error.
//! - Step-wise control for tests and simulations: [`EmbeddedDb::start_index_build`] +
//!   [`EmbeddedDb::step_index_build`], [`EmbeddedDb::cancel_index_build`]; recovery after a
//!   reopen: [`EmbeddedDb::pending_index_builds`] / [`EmbeddedDb::resume_index_builds`] (the
//!   embedded store has no background threads, so resuming is an explicit call).
//! - [`EmbeddedDb::drop_index`] marks the index dropping, deletes its entries and any build job
//!   record in the same transaction (the GC job of a later milestone does this asynchronously on
//!   a cluster).
//! - [`EmbeddedDb::index_scan`]: index range read returning the documents (TC-IDX-001 part).

use std::{
    fmt,
    ops::Bound,
    sync::{Arc, PoisonError, RwLock},
};

use rustegon_catalog::{
    CatalogRead as _, CollectionDescriptor, CollectionForWrite, IndexDescriptor, IndexKind,
    IndexSpec, IndexState,
    index::ops::{
        create_index, drop_index, list_indexes, mark_multikey, require_index, set_index_hidden,
        write_indexes,
    },
    ops::KvPairs,
    resolve_collection_for_write,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{Document, Value, rdoc};
use rustegon_index::{
    BuildConfig, BuildStep, IndexBuild, IndexError, IndexHit, NoPartialFilter, PartialFilter,
    apply_changes,
    build::{
        build_record_key, build_record_mutation, build_record_prefix, cancel_build,
        delete_build_record, pending_builds,
    },
    document_key_for_element, index_span, plan_changes, scan_index,
};
use rustegon_txn::{Txn, TxnError};

use super::{
    Body, EmbeddedDb, NANOS_PER_MILLI, apply, catalog, catalog_leased, existing_collection,
    require_database, version_ts,
};

/// Index entries as `(key, value)` pairs ([`EmbeddedDb::index_entry_pairs`]).
pub(super) type EntryPairs = Vec<(Vec<u8>, Vec<u8>)>;

/// A shared partial-index predicate evaluator.
pub type SharedPartialFilter = Arc<dyn PartialFilter + Send + Sync>;

/// The installed partial-index evaluator (`EmbeddedDb::open` installs the query engine's).
#[derive(Default)]
pub(super) struct FilterSlot(RwLock<Option<SharedPartialFilter>>);

impl fmt::Debug for FilterSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some();
        f.debug_struct("FilterSlot")
            .field("installed", &set)
            .finish()
    }
}

impl FilterSlot {
    fn get(&self) -> Option<SharedPartialFilter> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Splits an [`IndexError`] into the body's two error levels.
pub(super) fn split<T>(r: Result<T, IndexError>) -> Body<T> {
    match r {
        Ok(v) => Ok(Ok(v)),
        Err(IndexError::Txn(e)) => Err(e),
        Err(IndexError::Rejected(e)) => Ok(Err(e)),
    }
}

impl EmbeddedDb {
    /// Installs the evaluator of partial-index predicates (indexing.md §3). Without one,
    /// creating or maintaining a partial index fails with `RGN-1001`.
    pub fn set_partial_filter(&self, filter: SharedPartialFilter) {
        *self
            .filter
            .0
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(filter);
    }

    /// Maintains the indexes of `coll` for one document write, inside `txn` (FR-IDX-002):
    /// called by every write path before the document itself is written. A rejection
    /// (`RGN-1005`, `RGN-1008`, `RGN-1025`) is an inner error with nothing written.
    pub(super) fn write_indexes(
        &self,
        txn: &mut Txn,
        coll: &CollectionDescriptor,
        id: &Value,
        old: Option<&Document>,
        new: Option<&Document>,
    ) -> Body<()> {
        let indexes = match catalog_leased(txn, |r| write_indexes(r, coll.id))? {
            Ok(i) => i,
            Err(e) => return Ok(Err(e)),
        };
        if indexes.is_empty() {
            return Ok(Ok(()));
        }
        let installed = self.filter.get();
        let filter: &dyn PartialFilter = match &installed {
            Some(f) => f.as_ref(),
            None => &NoPartialFilter,
        };
        // Unique keys held by expired, not yet swept documents are free (`embedded/ttl.rs`).
        if let Some(doc) = new
            && coll.options.ttl.is_some()
        {
            req!(self.evict_expired_unique_owners(txn, coll, &indexes, id, doc, filter)?);
        }
        let changes = match split(plan_changes(&indexes, id, old, new, filter))? {
            Ok(c) => c,
            Err(e) => return Ok(Err(e)),
        };
        if !changes.newly_multikey.is_empty() && super::wrote_schema(txn) {
            // The flag cannot be set in its own transaction (it would wait for this one's
            // schema writes), and set here it would land together with the array entries, read
            // by other nodes under their cached non-multikey descriptor until the drain reached
            // them (ADR-046 point 5): refused, the write succeeds in a transaction of its own.
            return Ok(Err(Error::new(
                ErrorCode::SchemaChangeInProgress,
                "this write makes an index multikey in a transaction that also changes the \
                 schema: run it in a transaction of its own",
            )));
        }
        if !changes.newly_multikey.is_empty() {
            // ADR-046 point 5: readers on other nodes may plan with a cached non-multikey
            // descriptor (exact predicates, sort elimination), so no array entry may exist
            // before every node dropped it. The flag is set in its own transaction, whose
            // commit drains the cluster; this transaction restarts under the new descriptor.
            // An error of that transaction (the index dropped meanwhile) is left to the restart,
            // which reads the index list again.
            let marked =
                self.run(|t| mark_newly_multikey(t, coll, &indexes, &changes.newly_multikey));
            if let Err(e) = marked {
                tracing::debug!(error = %e, "marking an index multikey before a restart");
            }
            return Err(TxnError::Conflict(
                "an index became multikey: the transaction restarts under its new descriptor"
                    .into(),
            ));
        }
        if let Err(e) = split(apply_changes(txn, &changes))? {
            return Ok(Err(e));
        }
        mark_newly_multikey(txn, coll, &indexes, &changes.newly_multikey)
    }

    /// The index entries of the new document `doc` (`_id` = `id`) in `indexes`, as the write
    /// path computes them ([`EmbeddedDb::write_indexes`], same key generation), returned as
    /// `(key, value)` pairs instead of being written: the bulk import fast path stages them
    /// (FR-BLK-002). Also returns the ids of the indexes that saw an array value.
    ///
    /// # Errors
    /// The write path's rejections of `doc` (`RGN-1025`, `RGN-1008`, …).
    pub(super) fn index_entry_pairs(
        &self,
        indexes: &[IndexDescriptor],
        id: &Value,
        doc: &Document,
    ) -> Result<(EntryPairs, Vec<u32>), Error> {
        let installed = self.filter.get();
        let filter: &dyn PartialFilter = match &installed {
            Some(f) => f.as_ref(),
            None => &NoPartialFilter,
        };
        let changes = match plan_changes(indexes, id, None, Some(doc), filter) {
            Ok(c) => c,
            Err(IndexError::Rejected(e)) => return Err(e),
            Err(IndexError::Txn(e)) => return Err(Error::new(e.code(), e.to_string())),
        };
        let pairs = changes
            .put_entries()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect();
        Ok((pairs, changes.newly_multikey))
    }

    /// `CREATE INDEX` on `database.collection` (created implicitly like a write), built online
    /// with the default [`BuildConfig`] and driven to its end (module docs). Returns the public
    /// descriptor.
    ///
    /// # Errors
    /// `RGN-1001` (invalid spec; a partial index without an installed evaluator), `RGN-1020`,
    /// `RGN-1023`, `RGN-1030`, `RGN-1022` (unique violation in existing data), `RGN-1025` /
    /// `RGN-1008` from existing documents, `RGN-5005` if cancelled meanwhile, transaction
    /// errors.
    pub fn create_index(
        &self,
        database: &str,
        collection: &str,
        spec: &IndexSpec,
    ) -> Result<IndexDescriptor, Error> {
        self.create_index_with(database, collection, spec, &BuildConfig::default())
    }

    /// [`EmbeddedDb::create_index`] with explicit build settings (batch sizes).
    ///
    /// # Errors
    /// As [`EmbeddedDb::create_index`].
    pub fn create_index_with(
        &self,
        database: &str,
        collection: &str,
        spec: &IndexSpec,
        config: &BuildConfig,
    ) -> Result<IndexDescriptor, Error> {
        let mut build = self.start_index_build(database, collection, spec, config)?;
        let filter = self.filter_or_none();
        // No timer in the embedded store: throttling pauses are not waited (module docs).
        build.run(&self.coord, filter.as_ref(), &mut |_| {})
    }

    /// Starts an online build (the DDL transaction only) and returns the job handle; drive it
    /// with [`EmbeddedDb::step_index_build`].
    ///
    /// # Errors
    /// As [`EmbeddedDb::create_index`] for the definition errors.
    pub fn start_index_build(
        &self,
        database: &str,
        collection: &str,
        spec: &IndexSpec,
        config: &BuildConfig,
    ) -> Result<IndexBuild, Error> {
        self.check_disk_space()?;
        // A partial predicate must compile (syntax, names, functions) before anything is built.
        if let Some(text) = &spec.partial {
            rustegon_query::partial::bind_partial(text)?;
        }
        let installed = self.filter.get();
        if spec.partial.is_some() && installed.is_none() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "partial indexes need a predicate evaluator (not available yet)",
            ));
        }
        let (collection_id, index_id) =
            self.run(|txn| start_in_txn(txn, database, collection, spec))?;
        Ok(IndexBuild::new(collection_id, index_id, config.clone()))
    }

    /// Runs one step of `build` (one transaction).
    ///
    /// # Errors
    /// Transaction and storage errors (the step can be retried).
    pub fn step_index_build(&self, build: &mut IndexBuild) -> Result<BuildStep, Error> {
        let filter = self.filter_or_none();
        let step = build.step(&self.coord, filter.as_ref())?;
        self.note_build(build, &step);
        Ok(step)
    }

    /// Keeps the progress of a build for [`EmbeddedDb::index_build_ratio`].
    fn note_build(&self, build: &IndexBuild, step: &BuildStep) {
        let mut builds = self.builds.lock().unwrap_or_else(PoisonError::into_inner);
        let BuildStep::Continue { progress, .. } = step else {
            builds.remove(&build.index_id());
            return;
        };
        // Range-sharded: against the documents counted by the last `analyze`, if any; they may
        // be more by now, so never the whole.
        let counted = || {
            let stats = self.stats_cache.get(build.collection_id())?;
            let read = progress.docs_scanned.saturating_mul(1000);
            let permille = read.checked_div(stats.row_count)?.min(990);
            (progress.state == IndexState::Backfilling).then_some(permille)
        };
        let permille = progress.read_permille.map(u64::from).or_else(counted);
        match permille.and_then(|p| u32::try_from(p).ok()) {
            Some(permille) => builds.insert(build.index_id(), f64::from(permille) / 1000.0),
            None => builds.remove(&build.index_id()),
        };
    }

    /// How far the least advanced index build driven by this node has read its collection,
    /// 0 to 1 (FR-OPS-001); `None` when none runs, or none of them can tell: a range-sharded
    /// collection that was never analyzed.
    #[must_use]
    pub fn index_build_ratio(&self) -> Option<f64> {
        let builds = self.builds.lock().unwrap_or_else(PoisonError::into_inner);
        builds.values().copied().reduce(f64::min)
    }

    /// Cancels the in-progress build of index `name`: it becomes `Dropping` and its job turns
    /// into cleanup; returns the job handle to drive the cleanup (it ends with `RGN-5005`).
    ///
    /// # Errors
    /// `RGN-1021` (no such index), `RGN-1033` (the index has no running build, e.g. already
    /// public), `RGN-1030`, transaction errors.
    pub fn cancel_index_build(
        &self,
        database: &str,
        collection: &str,
        name: &str,
    ) -> Result<IndexBuild, Error> {
        let (coll, ix) = self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing_collection(collection)));
            };
            let ix = req!(catalog(txn, |r| require_index(r, &coll, name))?);
            Ok(Ok((coll, ix)))
        })?;
        if !cancel_build(&self.coord, &coll, ix.id)? {
            return Err(Error::new(
                ErrorCode::SchemaChangeInProgress,
                format!("index {name} has no running build"),
            ));
        }
        Ok(IndexBuild::new(coll.id, ix.id, BuildConfig::default()))
    }

    /// Handles on every unfinished build (after a reopen), resuming from their checkpoints.
    ///
    /// # Errors
    /// Transaction errors, corrupt job records.
    pub fn pending_index_builds(&self, config: &BuildConfig) -> Result<Vec<IndexBuild>, Error> {
        pending_builds(&self.coord, config)
    }

    /// Drives every unfinished build to its end (recovery after a reopen); one result per
    /// build: the public descriptor or why it was abandoned.
    ///
    /// # Errors
    /// Errors listing the builds; a step error stops the resumption (resumable again).
    pub fn resume_index_builds(
        &self,
        config: &BuildConfig,
    ) -> Result<Vec<Result<IndexDescriptor, Error>>, Error> {
        self.drive_builds(self.pending_index_builds(config)?)
    }

    /// Drives to their end the unfinished builds nobody drives (FR-IDX-003, PD-813): those whose
    /// job record is what it was at the previous call with the same `seen`; at the first one,
    /// all of them. A build whose node is gone is so taken over by the node that asks; two
    /// drivers of one build are safe (`rustegon_index::build`), only wasteful.
    ///
    /// # Errors
    /// As [`EmbeddedDb::resume_index_builds`]; call again.
    pub fn resume_stalled_index_builds(
        &self,
        config: &BuildConfig,
        seen: &mut Option<KvPairs>,
    ) -> Result<Vec<Result<IndexDescriptor, Error>>, Error> {
        let records = self.system_transaction(|t| t.scan_prefix(&build_record_prefix()))?;
        let before = seen.replace(records.clone());
        let stalled = |b: &IndexBuild| {
            let key = build_record_key(b.collection_id(), b.index_id());
            let of = |all: &KvPairs| all.iter().find(|(k, _)| *k == key).cloned();
            before.as_ref().is_none_or(|b| of(b) == of(&records))
        };
        let mut builds = self.pending_index_builds(config)?;
        builds.retain(stalled);
        self.drive_builds(builds)
    }

    fn drive_builds(
        &self,
        builds: Vec<IndexBuild>,
    ) -> Result<Vec<Result<IndexDescriptor, Error>>, Error> {
        let mut out = Vec::new();
        for mut build in builds {
            loop {
                match self.step_index_build(&mut build)? {
                    BuildStep::Continue { .. } => {}
                    BuildStep::Public(d) => {
                        out.push(Ok(d));
                        break;
                    }
                    BuildStep::Abandoned(e) => {
                        out.push(Err(e));
                        break;
                    }
                }
            }
        }
        Ok(out)
    }

    fn filter_or_none(&self) -> SharedPartialFilter {
        self.filter
            .get()
            .unwrap_or_else(|| Arc::new(NoPartialFilter))
    }

    /// `DROP INDEX name` on `database.collection`: the index becomes `Dropping`, its entries
    /// and any build job record are deleted in the same transaction (a racing build step then
    /// conflicts and finds the job gone, `rustegon_index::build` I5).
    ///
    /// # Errors
    /// `RGN-1021` (no such index), `RGN-1030` (database or collection missing), transaction
    /// errors.
    pub fn drop_index(&self, database: &str, collection: &str, name: &str) -> Result<(), Error> {
        let dropped_id = self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing_collection(collection)));
            };
            let (dropped, mutations) = match catalog(txn, |r| drop_index(r, &coll, name))? {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            apply(txn, &mutations)?;
            apply(txn, &[delete_build_record(coll.id, dropped.id)])?;
            let (start, end) = match index_span(&dropped) {
                Ok(s) => s,
                Err(e) => return Err(TxnError::Internal(e.to_string())),
            };
            for (key, _) in txn.scan(&start, &end, usize::MAX)? {
                txn.delete(&key)?;
            }
            Ok(Ok(dropped.id))
        })?;
        // FR-IDX-004: the counters of a dropped index are forgotten (ids are never reused).
        self.open_txns.usage.remove(dropped_id);
        Ok(())
    }

    /// `ALTER INDEX name SET HIDDEN | VISIBLE` on `database.collection`.
    ///
    /// # Errors
    /// `RGN-1021` (no such index), `RGN-1030` (database or collection missing), transaction
    /// errors.
    pub fn set_index_hidden(
        &self,
        database: &str,
        collection: &str,
        name: &str,
        hidden: bool,
    ) -> Result<(), Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing_collection(collection)));
            };
            let changed = req!(catalog(txn, |r| set_index_hidden(r, &coll, name, hidden))?);
            if let Some((_, mutations)) = changed {
                apply(txn, &mutations)?;
            }
            Ok(Ok(()))
        })
    }

    /// The non-dropping indexes of `database.collection` (empty if the collection is missing).
    ///
    /// # Errors
    /// `RGN-1030` for a missing database, transaction errors.
    pub fn list_indexes(
        &self,
        database: &str,
        collection: &str,
    ) -> Result<Vec<IndexDescriptor>, Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Ok(Vec::new()));
            };
            catalog(txn, |r| {
                Ok(list_indexes(r, coll.id)?
                    .into_iter()
                    .filter(|d| d.state != IndexState::Dropping)
                    .collect())
            })
        })
    }

    /// Diagnostics for consistency checks: every index descriptor of `database.collection` in
    /// every state (dropping included) with the number of raw entries in its span.
    ///
    /// # Errors
    /// `RGN-1030`, transaction errors.
    pub fn index_spans(
        &self,
        database: &str,
        collection: &str,
    ) -> Result<Vec<(IndexDescriptor, usize)>, Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing_collection(collection)));
            };
            let all = req!(catalog(txn, |r| list_indexes(r, coll.id))?);
            let mut out = Vec::with_capacity(all.len());
            for ix in all {
                let (start, end) = req!(index_span(&ix));
                let n = txn.scan(&start, &end, usize::MAX)?.len();
                out.push((ix, n));
            }
            Ok(Ok(out))
        })
    }

    /// Reads index `index` of `database.collection` within `[lower, upper]` (bounds are key
    /// tuples in index key order, `rustegon_index::scan`) and returns each hit with its
    /// document, in index order. Hits with `truncated` set must be re-checked by the caller.
    /// The index is read in whatever state it is (tests inspect builds in progress); only a
    /// `Public` one is complete.
    ///
    /// # Errors
    /// `RGN-1021`, `RGN-1030`, `RGN-5002` for an entry without its document (index and base
    /// data out of sync), transaction errors.
    pub fn index_scan(
        &self,
        database: &str,
        collection: &str,
        index: &str,
        lower: Bound<&[Option<Value>]>,
        upper: Bound<&[Option<Value>]>,
    ) -> Result<Vec<(IndexHit, Document)>, Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Err(missing_collection(collection)));
            };
            let ix = match catalog(txn, |r| require_index(r, &coll, index))? {
                Ok(ix) => ix,
                Err(e) => return Ok(Err(e)),
            };
            let hits = match split(scan_index(txn, &ix, lower, upper, usize::MAX))? {
                Ok(h) => h,
                Err(e) => return Ok(Err(e)),
            };
            let policy = req!(super::ttl::policy(txn, &coll)?);
            let mut out = Vec::with_capacity(hits.len());
            for hit in hits {
                let key = document_key_for_element(
                    coll.database_id,
                    coll.id,
                    coll.shard_key.shard_hash(),
                    &hit.id_element,
                );
                let Some(bytes) = txn.get(&key)? else {
                    return Ok(Err(Error::new(
                        ErrorCode::StorageCorruption,
                        format!("index {index} entry without its document"),
                    )));
                };
                match rdoc::decode(&bytes) {
                    // Expired documents are invisible to reads (FR-TTL-002).
                    Ok(doc)
                        if policy
                            .as_ref()
                            .is_some_and(|p| p.expired(&doc, txn.read_ts())) => {}
                    Ok(doc) => out.push((hit, doc)),
                    Err(e) => return Ok(Err(e.into())),
                }
            }
            Ok(Ok(out))
        })
    }
}

fn missing_collection(collection: &str) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("collection not found: {collection}"),
    )
    .with_detail("kind", "collection")
    .with_detail("name", collection)
}

/// Sets the `multikey` flag of the indexes that saw their first array value.
fn mark_newly_multikey(
    txn: &mut Txn,
    coll: &CollectionDescriptor,
    indexes: &[IndexDescriptor],
    newly: &[u32],
) -> Body<()> {
    for id in newly {
        let Some(ix) = indexes.iter().find(|i| i.id == *id) else {
            continue;
        };
        match catalog(txn, |r| mark_multikey(r, coll, ix))? {
            Ok(Some((_, mutations))) => apply(txn, &mutations)?,
            Ok(None) => {}
            Err(e) => return Ok(Err(e)),
        }
    }
    Ok(Ok(()))
}

/// The DDL transaction of an online build: resolves (or implicitly creates) the collection and
/// writes the `DeleteOnly` descriptor with its job record. Returns `(collection id, index id)`.
fn start_in_txn(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    spec: &IndexSpec,
) -> Body<(u32, u32)> {
    let db = req!(catalog(txn, |r| require_database(r, database))?);
    let (coll, create) = match req!(catalog(txn, |r| resolve_collection_for_write(
        r, &db, collection
    ))?) {
        CollectionForWrite::Existing(c) => (c, Vec::new()),
        CollectionForWrite::Create(c) => (c.descriptor, c.mutations),
    };
    // DEC-027: TTL is a collection option, a TTL index one more expiry source under it.
    // Checked before anything is written (an implicitly created collection has TTL off).
    if matches!(spec.kind, IndexKind::Ttl { .. }) && coll.options.ttl.is_none() {
        return Ok(Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "a TTL index needs TTL on in collection {collection} \
                 (ALTER COLLECTION {collection} SET (ttl = true))"
            ),
        )));
    }
    apply(txn, &create)?;
    let mut spec = spec.clone();
    let millis = version_ts(txn).wall / NANOS_PER_MILLI;
    spec.created_at_ms = i64::try_from(millis).unwrap_or(i64::MAX);
    let created = req!(catalog(txn, |r| create_index(r, &coll, spec))?);
    apply(txn, &created.mutations)?;
    let record = req!(build_record_mutation(&created.descriptor));
    apply(txn, &[record])?;
    Ok(Ok((coll.id, created.descriptor.id)))
}
