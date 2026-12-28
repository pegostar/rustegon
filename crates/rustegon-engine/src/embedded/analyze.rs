// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The statistics job in the embedded test API (M3 wave 2 lane G; query-engine.md §2, §2.1,
//! §8; FR-IDX-004 index sizes).
//!
//! [`EmbeddedDb::analyze`], or its steps for a caller that waits between them
//! ([`EmbeddedDb::start_analyze`]; PD-803, DEC-064):
//! 1. short **read-only** transactions (they take no write intents, so writers are never blocked)
//!    read the documents page by page, fed to [`StatsCollector`], then every index span (entry
//!    count and bytes). No transaction or page grows with the collection, so neither
//!    `txn.max_duration` nor memory bounds its size; in exchange the pages are not one snapshot:
//!    what is written meanwhile may or may not count. Without writers the numbers are exact;
//! 2. a small write transaction stores the new record under `0x02 't' collection_id` (stats
//!    format 1), if the collection is still the one that was read.
//!
//! Statistics are advisory and a concurrent `analyze` simply wins last. A previous record that
//! does not decode (corrupt, or a future format) is treated as absent and overwritten:
//! statistics are derived data. A run lives in memory: interrupted, it starts again.
//!
//! **Planner statistics** (M3 wave 3 lane J; FR-QL-001, *Provisional (PD-040)*): the query
//! engine's cost-based chooser reads statistics from a process-wide cache ([`StatsCache`]),
//! never through the query's transaction — a read of the stats key would join the read set of
//! every query and make each `analyze` conflict with concurrent readers. Policy:
//! - loaded lazily: the first query (or explicit transaction) after open reads every stored
//!   record in one read-only transaction; undecodable records are skipped (the collection is
//!   then planned by the rules); a failed load leaves the cache empty and is retried by the next
//!   query;
//! - refreshed write-through: [`EmbeddedDb::analyze`] puts its record into a loaded cache after
//!   the record committed; [`EmbeddedDb::refresh_statistics`], called periodically by the
//!   server, reads what other nodes stored; [`EmbeddedDb::reload_statistics`] drops the cache
//!   (next query reloads);
//! - correctness under MVCC does not depend on it: the statistics may be older or newer than
//!   the query's snapshot, or lost to a race between two `analyze` calls; they only choose
//!   among plans that all return the same rows.
//!
//! [`EmbeddedDb::collection_index_stats`] exposes FR-IDX-004: sizes from the stored record and
//! the executor's in-memory usage counters, added up over the cluster;
//! [`EmbeddedDb::index_stats`] is one index as this node knows it.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use rustegon_catalog::{
    CollectionDescriptor, IndexDescriptor, IndexState,
    index::ops::{list_indexes, require_index},
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    keyspace::{Family, family_prefix, is_document_key},
    rdoc,
};
use rustegon_index::{BuildConfig, index_span, scan_after};
use rustegon_query::stats::{
    CollectionStats, IndexSize, IndexUsage, STATS_CHANGE_THRESHOLD, StatsCollector, StatsConfig,
    decode_stats, encode_stats, significant_change, stats_key, stats_prefix,
};
use rustegon_txn::{AccessMode, Txn, TxnOptions};

use super::{
    Body, EmbeddedDb, MAX_ATTEMPTS, NANOS_PER_MILLI, catalog, existing_collection, prefix_end,
    version_ts,
};

/// Result of [`EmbeddedDb::analyze`].
#[derive(Debug, Clone, PartialEq)]
pub struct AnalyzeOutcome {
    /// The statistics just collected and stored.
    pub stats: CollectionStats,
    /// The record they replaced, if any (and readable).
    pub previous: Option<CollectionStats>,
    /// Whether cached plans of the collection must be invalidated (query-engine.md §8:
    /// statistics changed by more than 20 %, or there were none before).
    pub invalidate_plans: bool,
}

/// A collection of statistics under way ([`EmbeddedDb::start_analyze`]).
#[derive(Debug)]
pub struct AnalyzeRun {
    database: String,
    collection: CollectionDescriptor,
    collector: StatsCollector,
    /// What is left to read: the documents (`None`), then each index.
    spans: VecDeque<(Option<u32>, Vec<u8>, Vec<u8>)>,
    /// The last key read of the first span.
    cursor: Option<Vec<u8>>,
    sizes: Vec<IndexSize>,
}

fn read_only() -> TxnOptions {
    TxnOptions {
        access: AccessMode::ReadOnly,
        ..TxnOptions::default()
    }
}

/// The collection, `RGN-1030` if missing.
fn collection_of(txn: &mut Txn, database: &str, collection: &str) -> Body<CollectionDescriptor> {
    Ok(
        req!(existing_collection(txn, database, collection)?).ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                format!("collection not found: {collection}"),
            )
            .with_detail("kind", "collection")
            .with_detail("name", collection)
        }),
    )
}

/// The collection's indexes that are not being dropped, by name.
fn live_indexes(txn: &mut Txn, coll: &CollectionDescriptor) -> Body<Vec<IndexDescriptor>> {
    let mut indexes = req!(catalog(txn, |r| list_indexes(r, coll.id))?);
    indexes.retain(|i| i.state != IndexState::Dropping);
    indexes.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Ok(indexes))
}

impl EmbeddedDb {
    /// Collects and stores the statistics of `database.collection` (module docs), without the
    /// pauses of [`EmbeddedDb::step_analyze`].
    ///
    /// # Errors
    /// `RGN-1001` (invalid `config`), `RGN-1030` (database or collection missing), `RGN-5002`
    /// (undecodable document), transaction errors.
    pub fn analyze(
        &self,
        database: &str,
        collection: &str,
        config: &StatsConfig,
    ) -> Result<AnalyzeOutcome, Error> {
        let mut run = self.start_analyze(database, collection, config)?;
        while self.step_analyze(&mut run)?.is_some() {}
        self.finish_analyze(run)
    }

    /// Starts collecting the statistics of `database.collection`: drive it with
    /// [`EmbeddedDb::step_analyze`], then store them with [`EmbeddedDb::finish_analyze`].
    ///
    /// # Errors
    /// As [`EmbeddedDb::analyze`].
    pub fn start_analyze(
        &self,
        database: &str,
        collection: &str,
        config: &StatsConfig,
    ) -> Result<AnalyzeRun, Error> {
        config
            .validate()
            .map_err(|m| Error::new(ErrorCode::InvalidArgument, m))?;
        let (found, _) = self.coord.run(&read_only(), MAX_ATTEMPTS, |txn| {
            let coll = req!(collection_of(txn, database, collection)?);
            let indexes = req!(live_indexes(txn, &coll)?);
            Ok(Ok::<_, Error>((coll, indexes)))
        })?;
        let (coll, indexes) = found?;
        let paths: Vec<String> = indexes
            .iter()
            .flat_map(|i| i.fields.iter().map(|f| f.path.clone()))
            .collect();
        let start = family_prefix(coll.database_id, coll.id, Family::Document);
        let end = prefix_end(&start)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "document span without end"))?;
        let mut spans = VecDeque::from([(None, start, end)]);
        for ix in &indexes {
            let (start, end) = index_span(ix)?;
            spans.push_back((Some(ix.id), start, end));
        }
        Ok(AnalyzeRun {
            database: database.to_owned(),
            collector: StatsCollector::new(config.clone(), coll.database_id, coll.id, &paths),
            collection: coll,
            spans,
            cursor: None,
            sizes: Vec::with_capacity(indexes.len()),
        })
    }

    /// Reads one page (one transaction). `Some`: more to read, after this pause, which keeps
    /// the run to the I/O rate of an index build; `None`: everything was read.
    ///
    /// # Errors
    /// `RGN-5002` (undecodable document), transaction errors. The step can be retried.
    pub fn step_analyze(&self, run: &mut AnalyzeRun) -> Result<Option<Duration>, Error> {
        let Some((index, start, end)) = run.spans.front() else {
            return Ok(None);
        };
        let pace = BuildConfig::default();
        let (rows, _) = self.coord.run(&read_only(), MAX_ATTEMPTS, |txn| {
            scan_after(txn, start, run.cursor.as_deref(), end, pace.batch_docs)
        })?;
        // Decoded before anything is counted: a failed step leaves the run as it was.
        let hashed = run.collection.shard_key.shard_hash();
        let mut docs = Vec::new();
        if index.is_none() {
            // Counter keys share the document span (data-model.md §3.2).
            for (_, bytes) in rows.iter().filter(|(k, _)| is_document_key(k, hashed)) {
                docs.push((rdoc::decode(bytes)?, bytes.len()));
            }
        }
        for (doc, len) in &docs {
            run.collector.add_document(doc, *len);
        }
        let entries = rows.len() as u64;
        let bytes: u64 = rows.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
        if let Some(index_id) = *index {
            match run.sizes.last_mut().filter(|s| s.index_id == index_id) {
                Some(size) => {
                    size.entries += entries;
                    size.bytes += bytes;
                }
                None => run.sizes.push(IndexSize {
                    index_id,
                    entries,
                    bytes,
                }),
            }
        }
        run.cursor = None;
        if rows.len() < pace.batch_docs {
            run.spans.pop_front();
        } else {
            run.cursor = rows.into_iter().next_back().map(|(key, _)| key);
        }
        Ok((!run.spans.is_empty()).then(|| pace.pause_after(entries, bytes)))
    }

    /// Stores the statistics `run` collected.
    ///
    /// # Errors
    /// `RGN-1030` if the collection was dropped meanwhile, transaction errors.
    pub fn finish_analyze(&self, run: AnalyzeRun) -> Result<AnalyzeOutcome, Error> {
        let (database, coll) = (run.database, run.collection);
        let mut collected = run.collector.finish(0);
        collected.indexes = run.sizes;
        let key = stats_key(coll.id);
        let (stats, previous) = self.run(|txn| {
            let now = req!(collection_of(txn, &database, &coll.name)?);
            if now.id != coll.id {
                return Ok(Err(Error::new(
                    ErrorCode::NotFound,
                    format!("collection {} was dropped meanwhile", coll.name),
                )
                .with_detail("kind", "collection")));
            }
            let previous = txn.get(&key)?.and_then(|b| decode_stats(&b).ok());
            let millis = version_ts(txn).wall / NANOS_PER_MILLI;
            let mut stats = collected.clone();
            stats.collected_at_ms = i64::try_from(millis).unwrap_or(i64::MAX);
            txn.put(&key, req!(encode_stats(&stats)))?;
            Ok(Ok((stats, previous)))
        })?;
        self.stats_cache.put(&stats);
        let invalidate_plans = previous
            .as_ref()
            .is_none_or(|p| significant_change(p, &stats, STATS_CHANGE_THRESHOLD));
        Ok(AnalyzeOutcome {
            stats,
            previous,
            invalidate_plans,
        })
    }

    /// The stored statistics of `database.collection`, `None` if never analyzed (or the
    /// collection is missing).
    ///
    /// # Errors
    /// `RGN-1030` for a missing database, `RGN-5002` for an undecodable record, transaction
    /// errors.
    pub fn collection_stats(
        &self,
        database: &str,
        collection: &str,
    ) -> Result<Option<CollectionStats>, Error> {
        self.run(|txn| {
            let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
                return Ok(Ok(None));
            };
            Ok(match txn.get(&stats_key(coll.id))? {
                None => Ok(None),
                Some(b) => decode_stats(&b).map(Some),
            })
        })
    }
}

/// FR-IDX-004 statistics of one index ([`EmbeddedDb::index_stats`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexStats {
    /// Index id.
    pub index_id: u32,
    /// Index name.
    pub name: String,
    /// Entries at the last `analyze` (`None`: not measured yet).
    pub entries: Option<u64>,
    /// Bytes (keys + values) at the last `analyze` (`None`: not measured yet).
    pub bytes: Option<u64>,
    /// Usage since the node started (ops = lookups + scans, entries read, last use).
    pub usage: IndexUsage,
}

/// FR-IDX-004 statistics of a collection's indexes ([`EmbeddedDb::collection_index_stats`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionIndexStats {
    /// When the sizes were measured, ms since the epoch (`None`: never analyzed).
    pub measured_at_ms: Option<i64>,
    /// By name; the usage is the sum over the members that answered.
    pub indexes: Vec<IndexStats>,
    /// Members that did not answer: their usage is missing.
    pub unreachable: Vec<u64>,
}

/// `(entries, bytes)` of index `id` in a record.
fn size_of(stats: Option<&CollectionStats>, id: u32) -> (Option<u64>, Option<u64>) {
    stats
        .and_then(|s| s.indexes.iter().find(|i| i.index_id == id))
        .map_or((None, None), |i| (Some(i.entries), Some(i.bytes)))
}

/// Process-wide cache of the stored statistics records (module docs, "Planner statistics").
/// `None` = not loaded. The map is replaced, never mutated in place, so readers keep a
/// consistent snapshot without holding the lock.
#[derive(Debug, Default)]
pub(super) struct StatsCache {
    map: Mutex<Option<StatsMap>>,
}

/// Statistics by collection id.
type StatsMap = Arc<BTreeMap<u32, Arc<CollectionStats>>>;

impl StatsCache {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<StatsMap>> {
        // A poisoned lock is recovered: the guarded value is replaced atomically.
        self.map.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cached statistics of `collection_id` (`None`: not analyzed, or not loaded).
    pub(super) fn get(&self, collection_id: u32) -> Option<Arc<CollectionStats>> {
        self.lock()
            .as_ref()
            .and_then(|m| m.get(&collection_id).cloned())
    }

    fn loaded(&self) -> bool {
        self.lock().is_some()
    }

    /// Write-through of a committed record; a cache not loaded yet reads it from storage.
    fn put(&self, stats: &CollectionStats) {
        let mut guard = self.lock();
        if let Some(map) = guard.as_ref() {
            let mut next = BTreeMap::clone(map);
            next.insert(stats.collection_id, Arc::new(stats.clone()));
            *guard = Some(Arc::new(next));
        }
    }

    fn clear(&self) {
        *self.lock() = None;
    }
}

impl EmbeddedDb {
    /// Loads the statistics cache if needed (module docs). A failure leaves it unloaded:
    /// statistics are advisory, the query is then planned by the rules.
    pub(super) fn load_statistics(&self) {
        if self.stats_cache.loaded() {
            return;
        }
        if let Ok(map) = self.stored_statistics() {
            let mut guard = self.stats_cache.lock();
            if guard.is_none() {
                *guard = Some(Arc::new(map));
            }
        }
    }

    /// Reads the stored records again into a cache that is in use, so that this node plans
    /// with what another one collected (module docs).
    ///
    /// # Errors
    /// Transaction errors; the cache is then left as it is.
    pub fn refresh_statistics(&self) -> Result<(), Error> {
        if self.stats_cache.loaded() {
            // A local `analyze` that commits in between shows at the next refresh.
            let map = self.stored_statistics()?;
            *self.stats_cache.lock() = Some(Arc::new(map));
        }
        Ok(())
    }

    fn stored_statistics(&self) -> Result<BTreeMap<u32, Arc<CollectionStats>>, Error> {
        let prefix = stats_prefix();
        let end = prefix_end(&prefix)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "statistics span without end"))?;
        let (map, _) = self.coord.run(&read_only(), MAX_ATTEMPTS, |txn| {
            let mut map = BTreeMap::new();
            for (_, bytes) in txn.scan(&prefix, &end, usize::MAX)? {
                // An undecodable record is skipped (module docs).
                if let Ok(stats) = decode_stats(&bytes) {
                    map.insert(stats.collection_id, Arc::new(stats));
                }
            }
            Ok(map)
        })?;
        Ok(map)
    }

    /// Drops the planner's statistics cache; the next query reloads every stored record.
    pub fn reload_statistics(&self) {
        self.stats_cache.clear();
    }

    /// FR-IDX-004 statistics of index `index` of `database.collection` (module docs).
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), `RGN-1021` (no such index), transaction
    /// errors.
    pub fn index_stats(
        &self,
        database: &str,
        collection: &str,
        index: &str,
    ) -> Result<IndexStats, Error> {
        let ix = self.run(|txn| {
            let coll = req!(collection_of(txn, database, collection)?);
            catalog(txn, |r| require_index(r, &coll, index))
        })?;
        self.load_statistics();
        let stats = self.stats_cache.get(ix.collection_id);
        let (entries, bytes) = size_of(stats.as_deref(), ix.id);
        Ok(IndexStats {
            index_id: ix.id,
            name: ix.name,
            entries,
            bytes,
            usage: self.open_txns.usage.get(ix.id),
        })
    }

    /// FR-IDX-004: the indexes of `database.collection` with their size at the last `analyze`
    /// and their use since each member started. Blocking, at most 2 s for a member that does
    /// not answer.
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), transaction errors.
    pub fn collection_index_stats(
        &self,
        database: &str,
        collection: &str,
    ) -> Result<CollectionIndexStats, Error> {
        // The stored record, not the cache: another node may have just written it.
        let (read, _) = self.coord.run(&read_only(), MAX_ATTEMPTS, |txn| {
            let coll = req!(collection_of(txn, database, collection)?);
            let indexes = req!(live_indexes(txn, &coll)?);
            let stats = txn.get(&stats_key(coll.id))?;
            let stats = stats.and_then(|b| decode_stats(&b).ok());
            Ok(Ok::<_, Error>((indexes, stats)))
        })?;
        let (indexes, stats) = read?;
        let ids: Vec<u32> = indexes.iter().map(|i| i.id).collect();
        let (usage, unreachable) = self.cluster_index_usage(&ids);
        let indexes = indexes
            .into_iter()
            .zip(usage)
            .map(|(ix, usage)| {
                let (entries, bytes) = size_of(stats.as_ref(), ix.id);
                IndexStats {
                    index_id: ix.id,
                    name: ix.name,
                    entries,
                    bytes,
                    usage,
                }
            })
            .collect();
        Ok(CollectionIndexStats {
            measured_at_ms: stats.map(|s| s.collected_at_ms),
            indexes,
            unreachable,
        })
    }
}
