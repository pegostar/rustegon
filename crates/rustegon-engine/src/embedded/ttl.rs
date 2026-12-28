// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Document expiry on collections (FR-TTL-001/002; data-model.md §8, indexing.md §5.4,
//! database-engine.md §4 and §7; DEC-027, PD-280).
//!
//! - **Policy** ([`Expiry`]). A collection has TTL on when its options carry [`TtlOptions`]
//!   (DEC-027: TTL is a collection option; with it off nothing expires and reads pay no check).
//!   A document then expires at the earliest of its `_expiresAt` (a `datetime`; other types
//!   are ignored), with a default TTL `_createdAt` (`_updatedAt` with `reset_on_update`) + the
//!   TTL, and for every *public* TTL index (`CREATE TTL INDEX`, index descriptor format 2) the
//!   earliest `datetime` the index holds for the document + its `EXPIRE AFTER`. A TTL index
//!   needs TTL on (`RGN-1001` otherwise); turning TTL off leaves it an ordinary index.
//! - **Read path.** A document is hidden from every read whose timestamp is at or past its
//!   expiry (`expiry ≤ read_ts.wall`): point reads, scans, index scans and the targets of
//!   updates and deletes all go through [`Expiry::expired`]. The policy is evaluated at read
//!   time from the descriptors the read uses, so a changed TTL applies to every document at
//!   once and a TTL index applies from the moment it is public.
//! - **Expiry index** (collection option only). Every write to a collection with TTL on
//!   maintains, in the same transaction, one entry per document expiring by the option:
//!   `I ‖ 0 (u32) ‖ enc(datetime expiry) ‖ enc(_id)` (index id 0 is never allocated, ids start
//!   at 100, so it cannot collide with a secondary index; keyspace layout v1 unchanged). Entries
//!   are only a work list: the sweeper re-checks the document, so a stale entry (left by a TTL
//!   change) is harmless and is dropped when its time comes. A TTL index needs no such list:
//!   its own entries, maintained and built like any index's, are the work list.
//! - **Sweeper** ([`EmbeddedDb::ttl_sweep`], the `ttl_delete` job; `rustegond` runs it every
//!   `ttl.interval` at ≤ `ttl.rate`): scans the expiry entries up to its read timestamp, then
//!   the `datetime` entries ≤ `now − expireAfter` of each public TTL index, in batches of at
//!   most [`SWEEP_BATCH`] documents, each one ordinary transaction deleting the expired
//!   documents through the shared write path (indexes, revisions; reason "ttl"). Deletion is
//!   therefore as durable and isolated as any user delete.
//! - **TTL change.** Setting or changing the TTL re-indexes the expiry entries of the existing
//!   documents in batches after the change commits ([`EmbeddedDb::reindex_expiry`]). The DDL
//!   transaction writes an index build record for index id 0 (index build record format 1,
//!   [`EXPIRY_INDEX_ID`]) and every batch advances its cursor, so a crash in between is resumed
//!   by the next sweep pass instead of leaving documents hidden but never swept.
//! - **Unique indexes.** An expired document is absent for readers but its unique entries stay
//!   until it is swept; a write whose unique key is held by an expired document deletes that
//!   document first (as the sweeper would), so it does not fail `RGN-1005`.
//!
//! Every timestamp comes from the transaction (the HLC over the injected clock), never from
//! wall time read here, so a simulated clock drives expiry deterministically.

use std::ops::Bound;

use rustegon_catalog::{
    CollectionDescriptor, Descriptor, DescriptorState, IndexDescriptor, IndexKind, IndexState,
    TtlOptions, get_descriptor, index::ops::list_indexes,
};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    keyenc::{Direction, decode_element, encode_element, encode_key},
    keyspace::{ShardHash, delete_reason_key, index_entry_key, unique_index_key},
    path::FieldPath,
    rdoc,
};
use rustegon_index::{
    EntryValue, PartialFilter,
    build::{
        EXPIRY_INDEX_ID,
        record::{
            BuildRecord, build_record_key, build_record_prefix, decode_build_record,
            encode_build_record,
        },
    },
    document_key_for_element, index_entries, path_values, scan_index_page,
};
use rustegon_mvcc::Timestamp;
use rustegon_txn::Txn;

use super::{
    Body, CREATED_AT, EmbeddedDb, ID, NANOS_PER_MILLI, UPDATED_AT, catalog, catalog_leased,
    doc_key, doc_rows, existing_collection, indexes::split,
};

/// `_expiresAt` field name (data-model.md §8).
pub const EXPIRES_AT: &str = "_expiresAt";
/// Documents deleted per sweeper transaction (indexing.md §5.4: txns of ≤ 1000).
pub const SWEEP_BATCH: usize = 1000;
/// Documents re-indexed per transaction after a TTL change.
const REINDEX_BATCH: usize = 1000;
/// Milliseconds per second.
const MILLIS_PER_SEC: i64 = 1000;

/// What one [`EmbeddedDb::ttl_sweep`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TtlSweepOutcome {
    /// Expired documents deleted.
    pub deleted: u64,
    /// Whether it stopped at its document limit with expired documents possibly left.
    pub more: bool,
}

fn secs_to_ms(secs: u64) -> i64 {
    i64::try_from(secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(MILLIS_PER_SEC)
}

/// The expiry of `doc` in ms since the epoch under the collection option `ttl` alone (the
/// expiry index), `None` if it never expires by it.
#[must_use]
pub fn expiry_ms(ttl: &TtlOptions, doc: &Document) -> Option<i64> {
    let own = match doc.get(EXPIRES_AT) {
        Some(Value::DateTime(ms)) => Some(*ms),
        _ => None,
    };
    let default = ttl.expire_after_secs.and_then(|secs| {
        let base = if ttl.reset_on_update {
            UPDATED_AT
        } else {
            CREATED_AT
        };
        match doc.get(base) {
            Some(Value::DateTime(ms)) => Some(ms.saturating_add(secs_to_ms(secs))),
            _ => None,
        }
    });
    earliest(own, default)
}

fn earliest(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Whether an expiry `ms` is reached at `ts`: `expiry ≤ ts.wall` (data-model.md §8), compared
/// in nanoseconds so no rounding moves the instant.
fn reached(ms: i64, ts: Timestamp) -> bool {
    i128::from(ms) * i128::from(NANOS_PER_MILLI) <= i128::from(ts.wall)
}

/// A public TTL index of the policy.
struct TtlIndex {
    index: IndexDescriptor,
    path: FieldPath,
    expire_after_secs: u64,
}

/// The expiry policy of a collection with TTL on, at one snapshot (module docs).
pub(super) struct Expiry {
    ttl: TtlOptions,
    indexes: Vec<TtlIndex>,
}

/// The expiry of `doc` (ms since the epoch) under `ttl` and the public TTL indexes `indexes`
/// (field, seconds), `None` if it never expires.
fn expiry_at<'a>(
    ttl: &TtlOptions,
    indexes: impl Iterator<Item = (&'a FieldPath, u64)>,
    doc: &Document,
) -> Option<i64> {
    let mut at = expiry_ms(ttl, doc);
    for (path, secs) in indexes {
        // The earliest datetime the index holds (indexing.md §5.4: "array of datetimes:
        // min used"); other values are ignored.
        let min = path_values(doc, path)
            .into_iter()
            .filter_map(|v| match v {
                Value::DateTime(ms) => Some(ms),
                _ => None,
            })
            .min();
        at = earliest(at, min.map(|ms| ms.saturating_add(secs_to_ms(secs))));
    }
    at
}

impl Expiry {
    /// The expiry of `doc` (ms since the epoch), `None` if it never expires.
    fn expiry_ms(&self, doc: &Document) -> Option<i64> {
        let indexes = self.indexes.iter().map(|t| (&t.path, t.expire_after_secs));
        expiry_at(&self.ttl, indexes, doc)
    }

    /// Whether `doc` is expired for a read at `ts`.
    pub(super) fn expired(&self, doc: &Document, ts: Timestamp) -> bool {
        self.expiry_ms(doc).is_some_and(|ms| reached(ms, ts))
    }
}

/// What a reader of `coll` sees of its stored rows, as a range fragment applies it (PD-750):
/// its documents — not the counter keys nested under them (data-model.md §3.2) — not expired at
/// the read timestamp (FR-TTL-002), the rule `doc_rows` applies with `hide_expired`. The gateway
/// sends it: it read the expiry policy at its read timestamp through the schema lease cache
/// (ADR-046), so the leaseholder reads no catalog of its own.
///
/// As a value: `{hashed: bool, ttl: null | {after: int64 | null, reset: bool, indexes:
/// [[path, seconds], …]}}`.
pub(super) struct Visibility {
    shard: ShardHash,
    ttl: Option<(TtlOptions, Vec<(FieldPath, u64)>)>,
}

impl Visibility {
    /// The rule of `coll` with the expiry policy `policy` ([`policy`]), as a value.
    pub(super) fn value(coll: &CollectionDescriptor, policy: Option<&Expiry>) -> Value {
        let mut d = Document::new();
        d.insert(
            "hashed",
            Value::Bool(coll.shard_key.shard_hash() == ShardHash::Hashed),
        );
        let ttl = policy.map_or(Value::Null, |p| {
            let mut t = Document::new();
            t.insert(
                "after",
                p.ttl.expire_after_secs.map_or(Value::Null, |s| {
                    Value::Int64(i64::try_from(s).unwrap_or(i64::MAX))
                }),
            );
            t.insert("reset", Value::Bool(p.ttl.reset_on_update));
            let indexes = p.indexes.iter().filter_map(|i| {
                let path = i.index.fields.first()?.path.clone();
                let secs = i64::try_from(i.expire_after_secs).unwrap_or(i64::MAX);
                Some(Value::Array(vec![Value::String(path), Value::Int64(secs)]))
            });
            t.insert("indexes", Value::Array(indexes.collect()));
            Value::Object(t)
        });
        d.insert("ttl", ttl);
        Value::Object(d)
    }

    /// The rule of a value of [`Visibility::value`], `None` if it is not one.
    pub(super) fn from_value(v: &Value) -> Option<Self> {
        let Value::Object(d) = v else {
            return None;
        };
        let shard = match d.get("hashed")? {
            Value::Bool(true) => ShardHash::Hashed,
            Value::Bool(false) => ShardHash::Unhashed,
            _ => return None,
        };
        let ttl = match d.get("ttl")? {
            Value::Null => None,
            Value::Object(t) => {
                let after = match t.get("after")? {
                    Value::Null => None,
                    Value::Int64(s) => Some(u64::try_from(*s).ok()?),
                    _ => return None,
                };
                let Value::Bool(reset) = t.get("reset")? else {
                    return None;
                };
                let Value::Array(items) = t.get("indexes")? else {
                    return None;
                };
                let mut indexes = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Array(pair) = item else {
                        return None;
                    };
                    let [Value::String(path), Value::Int64(secs)] = pair.as_slice() else {
                        return None;
                    };
                    indexes.push((FieldPath::parse(path).ok()?, u64::try_from(*secs).ok()?));
                }
                let options = TtlOptions {
                    expire_after_secs: after,
                    reset_on_update: *reset,
                };
                Some((options, indexes))
            }
            _ => return None,
        };
        Some(Self { shard, ttl })
    }

    /// Whether the stored row at `key` is a document's own key.
    pub(super) fn is_document(&self, key: &[u8]) -> bool {
        rustegon_doc::keyspace::is_document_key(key, self.shard)
    }

    /// Whether `doc` is expired for a read at `ts`.
    pub(super) fn expired(&self, doc: &Document, ts: Timestamp) -> bool {
        self.ttl.as_ref().is_some_and(|(ttl, indexes)| {
            let indexes = indexes.iter().map(|(p, s)| (p, *s));
            expiry_at(ttl, indexes, doc).is_some_and(|ms| reached(ms, ts))
        })
    }
}

/// The expiry policy of `coll` in `txn`: `None` with TTL off, without any catalog read
/// (DEC-027: such reads pay no expiry check).
pub(super) fn policy(txn: &mut Txn, coll: &CollectionDescriptor) -> Body<Option<Expiry>> {
    let Some(ttl) = coll.options.ttl else {
        return Ok(Ok(None));
    };
    let mut indexes = Vec::new();
    for index in req!(catalog_leased(txn, |r| list_indexes(r, coll.id))?) {
        if let (IndexKind::Ttl { expire_after_secs }, IndexState::Public, Some(f)) =
            (index.kind, index.state, index.fields.first())
        {
            let path = req!(FieldPath::parse(&f.path));
            indexes.push(TtlIndex {
                index,
                path,
                expire_after_secs,
            });
        }
    }
    Ok(Ok(Some(Expiry { ttl, indexes })))
}

/// Whether `doc` of `coll` is hidden from a read in `txn` (always `false` with TTL off).
// shortcut: loads the policy (one prefix scan of the index descriptors) per call in TTL
// collections; cache it by (collection id, version) — every index change bumps the version —
// if per-document fetches of TTL collections show up in profiles.
pub(super) fn hidden(txn: &mut Txn, coll: &CollectionDescriptor, doc: &Document) -> Body<bool> {
    let Some(p) = req!(policy(txn, coll)?) else {
        return Ok(Ok(false));
    };
    Ok(Ok(p.expired(doc, txn.read_ts())))
}

/// The expiry-index entry of document `id` expiring at `ms`.
fn entry_key(coll: &CollectionDescriptor, ms: i64, id: &Value) -> Result<Vec<u8>, Error> {
    let at = encode_key(&[(Some(&Value::DateTime(ms)), Direction::Ascending)])?;
    Ok(index_entry_key(
        coll.database_id,
        coll.id,
        EXPIRY_INDEX_ID,
        &at,
        id,
    )?)
}

/// The span of the expiry index of `coll`: every entry starts with this prefix.
fn index_prefix(coll: &CollectionDescriptor) -> Vec<u8> {
    let mut k = unique_index_key(coll.database_id, coll.id, EXPIRY_INDEX_ID, &[]);
    // `unique_index_key` builds the `U` family; the expiry index lives in `I`.
    k[10] = rustegon_doc::keyspace::Family::Index as u8;
    k
}

/// `(expiry ms, _id)` of an expiry-index entry.
fn parse_entry(prefix_len: usize, key: &[u8]) -> Result<(i64, Value), Error> {
    let corrupt = || Error::new(ErrorCode::StorageCorruption, "malformed expiry index entry");
    let rest = key.get(prefix_len..).ok_or_else(corrupt)?;
    let (at, n) = decode_element(rest, Direction::Ascending)?;
    let (id, _) = decode_element(rest.get(n..).ok_or_else(corrupt)?, Direction::Ascending)?;
    match (at, id) {
        (Some(Value::DateTime(ms)), Some(id)) => Ok((ms, id)),
        _ => Err(corrupt()),
    }
}

/// Maintains the expiry index for one document write (`old` → `new`), in the write's
/// transaction (module docs). No-op with TTL off.
pub(super) fn write_expiry(
    txn: &mut Txn,
    coll: &CollectionDescriptor,
    id: &Value,
    old: Option<&Document>,
    new: Option<&Document>,
) -> Body<()> {
    let Some(ttl) = &coll.options.ttl else {
        return Ok(Ok(()));
    };
    let before = old.and_then(|d| expiry_ms(ttl, d));
    let after = new.and_then(|d| expiry_ms(ttl, d));
    if before == after {
        return Ok(Ok(()));
    }
    if let Some(ms) = before {
        txn.delete(&req!(entry_key(coll, ms, id)))?;
    }
    if let Some(ms) = after {
        txn.put(&req!(entry_key(coll, ms, id)), Vec::new())?;
    }
    Ok(Ok(()))
}

/// The expiry-index entry key that [`write_expiry`] writes (with an empty value) for the new
/// document `doc` (`_id` = `id`), `None` when it does not expire by the option: the bulk
/// import fast path stages it instead (FR-BLK-002).
pub(super) fn expiry_entry(
    coll: &CollectionDescriptor,
    id: &Value,
    doc: &Document,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(ttl) = &coll.options.ttl else {
        return Ok(None);
    };
    expiry_ms(ttl, doc)
        .map(|ms| entry_key(coll, ms, id))
        .transpose()
}

/// In the transaction changing the TTL of `coll`: (re)starts its expiry re-index from the
/// first document (module docs, "TTL change").
pub(super) fn start_reindex(txn: &mut Txn, coll: &CollectionDescriptor) -> Body<()> {
    let record = BuildRecord::new(coll.database_id, coll.id, EXPIRY_INDEX_ID);
    txn.put(&record.key(), req!(encode_build_record(&record)))?;
    Ok(Ok(()))
}

impl EmbeddedDb {
    /// Deletes the expired documents holding a unique key `new` (document `id`) is about to
    /// take (module docs, "Unique indexes"), so the write does not fail `RGN-1005` on a
    /// document no reader sees. No-op with TTL off. Errors computing the keys are left to the
    /// index maintenance that follows.
    pub(super) fn evict_expired_unique_owners(
        &self,
        txn: &mut Txn,
        coll: &CollectionDescriptor,
        indexes: &[IndexDescriptor],
        id: &Value,
        new: &Document,
        filter: &dyn PartialFilter,
    ) -> Body<()> {
        let mut unique = indexes
            .iter()
            .filter(|i| i.unique && i.state.adds_entries())
            .peekable();
        if unique.peek().is_none() {
            return Ok(Ok(()));
        }
        let Some(policy) = req!(policy(txn, coll)?) else {
            return Ok(Ok(()));
        };
        let mut own = Vec::new();
        req!(encode_element(&mut own, Some(id), Direction::Ascending));
        for index in unique {
            let Ok(entries) = index_entries(index, id, new, filter) else {
                continue;
            };
            for key in entries.entries.keys() {
                let Some(value) = txn.get(key)? else {
                    continue;
                };
                let Ok(EntryValue {
                    id_element: Some(owner),
                    ..
                }) = EntryValue::decode(&value)
                else {
                    continue;
                };
                if owner == own {
                    continue;
                }
                let doc_key = document_key_for_element(
                    coll.database_id,
                    coll.id,
                    coll.shard_key.shard_hash(),
                    &owner,
                );
                let Some(bytes) = txn.get(&doc_key)? else {
                    continue;
                };
                let doc = req!(rdoc::decode(&bytes).map_err(Error::from));
                if policy.expired(&doc, txn.read_ts())
                    && let Some(owner_id) = doc.get(ID).cloned()
                {
                    req!(self.delete_expired(txn, coll, &owner_id, &doc)?);
                }
            }
        }
        Ok(Ok(()))
    }

    /// Deletes the expired document `old` through the shared delete path and records why: a
    /// tombstone at its delete-reason key in the same transaction, from which change data
    /// capture gives the delete event `reason: "ttl"` (data-model.md §8, §9; TC-TTL-008,
    /// PD-337). Committed or not with the delete, so the same after a crash and on every
    /// replica.
    fn delete_expired(
        &self,
        txn: &mut Txn,
        coll: &CollectionDescriptor,
        id: &Value,
        old: &Document,
    ) -> Body<()> {
        req!(self.delete_in(txn, coll, id, old)?);
        txn.delete(&delete_reason_key(&req!(doc_key(coll, id))))?;
        Ok(Ok(()))
    }

    /// One pass of the `ttl_delete` job (FR-TTL-002; module docs): first resumes the expiry
    /// re-indexes a crash interrupted, then deletes the documents of every collection with TTL
    /// on (XDC target databases aside) that are expired at the pass's read timestamps, at most
    /// `max_docs` in all, in transactions of at most [`SWEEP_BATCH`] documents.
    ///
    /// # Errors
    /// Transaction and storage errors; documents deleted by the batches committed before the
    /// error stay deleted.
    pub fn ttl_sweep(&self, max_docs: usize) -> Result<TtlSweepOutcome, Error> {
        self.resume_expiry_reindexes()?;
        let mut outcome = TtlSweepOutcome::default();
        let mut left = max_docs;
        for database in self.list_databases()? {
            // An XDC target's documents follow its source, whose deletes arrive by the stream;
            // the fence would refuse these deletes anyway (ADR-049 point 7, DEC-050 (3)).
            if matches!(
                database.options.xdc,
                Some(rustegon_catalog::XdcRole::Target { .. })
            ) {
                continue;
            }
            for coll in self.list_collections(&database.name)? {
                if coll.options.ttl.is_none() {
                    continue;
                }
                loop {
                    if left == 0 {
                        outcome.more = true;
                        return Ok(outcome);
                    }
                    let batch = left.min(SWEEP_BATCH);
                    let (deleted, more) =
                        self.run(|txn| self.sweep_batch(txn, &database.name, &coll.name, batch))?;
                    outcome.deleted += deleted as u64;
                    self.ttl_deleted
                        .fetch_add(deleted as u64, std::sync::atomic::Ordering::Relaxed);
                    left -= deleted.min(left);
                    if !more {
                        break;
                    }
                }
            }
        }
        Ok(outcome)
    }

    /// Expired documents the sweeps of this node deleted since it started (FR-OPS-001).
    #[must_use]
    pub fn ttl_deleted(&self) -> u64 {
        self.ttl_deleted.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// One sweeper transaction over `database.collection`: returns the documents deleted and
    /// whether entries due may be left. Looks at most `batch` entries.
    fn sweep_batch(
        &self,
        txn: &mut Txn,
        database: &str,
        collection: &str,
        batch: usize,
    ) -> Body<(usize, bool)> {
        // Re-read in the transaction: the TTL or the collection may have changed meanwhile.
        let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
            return Ok(Ok((0, false)));
        };
        let Some(policy) = req!(policy(txn, &coll)?) else {
            return Ok(Ok((0, false)));
        };
        let ttl = policy.ttl;
        let now = txn.read_ts();
        let now_ms = i64::try_from(now.wall / NANOS_PER_MILLI).unwrap_or(i64::MAX);
        let prefix = index_prefix(&coll);
        // Entries due: expiry ≤ now_ms, i.e. before the first key of `now_ms + 1`.
        let end = req!(entry_bound(&prefix, now_ms.saturating_add(1)));
        let entries = txn.scan(&prefix, &end, batch)?;
        let mut more = entries.len() == batch;
        let mut budget = batch - entries.len();
        let mut deleted = 0;
        for (key, _) in entries {
            let (at, id) = req!(parse_entry(prefix.len(), &key));
            let doc_key = req!(doc_key(&coll, &id));
            let current = match txn.get(&doc_key)? {
                Some(bytes) => Some(req!(rdoc::decode(&bytes).map_err(Error::from))),
                None => None,
            };
            // The option's expiry: the entry the document's writes keep.
            let expiry = current.as_ref().and_then(|d| expiry_ms(&ttl, d));
            match &current {
                Some(doc) if policy.expired(doc, now) => {
                    // The shared delete path removes the entry of `expiry` with the indexes.
                    req!(self.delete_expired(txn, &coll, &id, doc)?);
                    deleted += 1;
                    if expiry != Some(at) {
                        txn.delete(&key)?;
                    }
                }
                _ => {
                    // Stale: the document is gone or expires later (a TTL change, module
                    // docs); its current entry, if any, was written with it.
                    txn.delete(&key)?;
                    if let Some(ms) = expiry {
                        txn.put(&req!(entry_key(&coll, ms, &id)), Vec::new())?;
                    }
                }
            }
        }
        // TTL indexes: their `datetime` entries ≤ now − expireAfter (indexing.md §5.4).
        for t in &policy.indexes {
            if budget == 0 {
                more = true;
                break;
            }
            let cutoff = now_ms.saturating_sub(secs_to_ms(t.expire_after_secs));
            let lower = [Some(Value::DateTime(i64::MIN))];
            let upper = [Some(Value::DateTime(cutoff))];
            let page = req!(split(scan_index_page(
                txn,
                &t.index,
                Bound::Included(&lower),
                Bound::Included(&upper),
                None,
                budget,
            ))?);
            let full = page.hits.len() == budget;
            budget -= page.hits.len();
            let mut progressed = false;
            for hit in page.hits {
                let key = document_key_for_element(
                    coll.database_id,
                    coll.id,
                    coll.shard_key.shard_hash(),
                    &hit.id_element,
                );
                // Gone: another entry of the same (multikey) document deleted it in this batch.
                let Some(bytes) = txn.get(&key)? else {
                    continue;
                };
                let doc = req!(rdoc::decode(&bytes).map_err(Error::from));
                if policy.expired(&doc, now)
                    && let Some(id) = doc.get(ID).cloned()
                {
                    req!(self.delete_expired(txn, &coll, &id, &doc)?);
                    deleted += 1;
                    progressed = true;
                }
            }
            // Entries are transactional, so a due entry is an expired document; `progressed`
            // only guards the loop against a full page it cannot shrink.
            more |= full && progressed;
        }
        Ok(Ok((deleted, more)))
    }

    /// Drives the expiry re-index of collection `collection_id` to its end from its persisted
    /// checkpoint (module docs, "TTL change"), in batches of their own transactions. Ends at
    /// once when there is no re-index record; drops the record when the collection is gone or
    /// its TTL is off.
    ///
    /// # Errors
    /// Transaction errors; the batches committed before the error stay, and the next call
    /// resumes after them.
    pub(super) fn reindex_expiry(&self, collection_id: u32) -> Result<(), Error> {
        let key = build_record_key(collection_id, EXPIRY_INDEX_ID);
        loop {
            let done = self.run(|txn| {
                let Some(bytes) = txn.get(&key)? else {
                    return Ok(Ok(true));
                };
                let mut record = req!(decode_build_record(&bytes));
                let coll = match req!(catalog(txn, |r| get_descriptor(r, collection_id))?) {
                    Some(Descriptor::Collection(c))
                        if c.state == DescriptorState::Public && c.options.ttl.is_some() =>
                    {
                        c
                    }
                    _ => {
                        txn.delete(&key)?;
                        return Ok(Ok(true));
                    }
                };
                let Some(ttl) = coll.options.ttl else {
                    return Ok(Ok(true));
                };
                let (start, end) = req!(super::document_span(&coll));
                let start = record.cursor.clone().unwrap_or(start);
                let (rows, resume) = req!(doc_rows(
                    txn,
                    &coll,
                    &start,
                    &end,
                    REINDEX_BATCH,
                    false,
                    None
                )?);
                record.docs_scanned += rows.len() as u64;
                for (_, doc) in &rows {
                    let Some(id) = doc.get(ID) else {
                        continue;
                    };
                    if let Some(ms) = expiry_ms(&ttl, doc) {
                        txn.put(&req!(entry_key(&coll, ms, id)), Vec::new())?;
                        record.entries_written += 1;
                    }
                }
                if let Some(cursor) = resume {
                    record.cursor = Some(cursor);
                    txn.put(&key, req!(encode_build_record(&record)))?;
                    Ok(Ok(false))
                } else {
                    txn.delete(&key)?;
                    Ok(Ok(true))
                }
            })?;
            if done {
                return Ok(());
            }
        }
    }

    /// Finishes every expiry re-index a crash interrupted (module docs, "TTL change").
    ///
    /// # Errors
    /// Transaction errors, corrupt records.
    pub(super) fn resume_expiry_reindexes(&self) -> Result<(), Error> {
        let prefix = build_record_prefix();
        let end = rustegon_index::scan::prefix_end(&prefix)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "build record span without end"))?;
        let rows = self.run(|txn| Ok(Ok(txn.scan(&prefix, &end, usize::MAX)?)))?;
        for (_, value) in rows {
            let record = decode_build_record(&value)?;
            if record.index_id == EXPIRY_INDEX_ID {
                self.reindex_expiry(record.collection_id)?;
            }
        }
        Ok(())
    }
}

/// The first key of the entries expiring at `ms`.
fn entry_bound(prefix: &[u8], ms: i64) -> Result<Vec<u8>, Error> {
    let mut k = prefix.to_vec();
    k.extend_from_slice(&encode_key(&[(
        Some(&Value::DateTime(ms)),
        Direction::Ascending,
    )])?);
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(fields: &[(&str, Value)]) -> Document {
        let mut d = Document::new();
        for (n, v) in fields {
            d.insert(*n, v.clone());
        }
        d
    }

    #[test]
    fn tc_ttl_001_expiry_is_the_earliest_source() {
        let per_doc = TtlOptions::default();
        let default = TtlOptions {
            expire_after_secs: Some(10),
            reset_on_update: false,
        };
        let reset = TtlOptions {
            reset_on_update: true,
            ..default
        };
        let d = doc(&[
            (CREATED_AT, Value::DateTime(1_000)),
            (UPDATED_AT, Value::DateTime(5_000)),
        ]);
        assert_eq!(expiry_ms(&per_doc, &d), None);
        assert_eq!(expiry_ms(&default, &d), Some(11_000));
        assert_eq!(expiry_ms(&reset, &d), Some(15_000));
        let mut e = d.clone();
        e.insert(EXPIRES_AT, Value::DateTime(7_000));
        assert_eq!(expiry_ms(&per_doc, &e), Some(7_000));
        assert_eq!(expiry_ms(&default, &e), Some(7_000));
        e.insert(EXPIRES_AT, Value::DateTime(90_000));
        assert_eq!(expiry_ms(&default, &e), Some(11_000));
        // Not a datetime: ignored (feature-analysis F20).
        e.insert(EXPIRES_AT, Value::Int64(1));
        assert_eq!(expiry_ms(&per_doc, &e), None);
    }

    /// TTL index: the earliest datetime of the field (array: min) + `EXPIRE AFTER`, combined
    /// with the collection option by `min` (indexing.md §5.4, data-model.md §8).
    #[test]
    fn tc_ttl_009_ttl_index_expiry_uses_the_earliest_datetime() {
        let index = |path: &str, secs| TtlIndex {
            index: rustegon_catalog::IndexDescriptor {
                id: 100,
                database_id: 1,
                collection_id: 2,
                name: "t".into(),
                kind: IndexKind::Ttl {
                    expire_after_secs: secs,
                },
                fields: vec![rustegon_catalog::IndexField::asc(path)],
                unique: false,
                sparse: false,
                partial: None,
                hidden: false,
                scope: rustegon_catalog::IndexScope::Global,
                state: IndexState::Public,
                origin: rustegon_catalog::IndexOrigin::Manual,
                version: 1,
                include: vec![],
                multikey: false,
                created_at_ms: 0,
            },
            path: FieldPath::parse(path).unwrap(),
            expire_after_secs: secs,
        };
        let p = Expiry {
            ttl: TtlOptions::default(),
            indexes: vec![index("seen", 10)],
        };
        let arr = doc(&[(
            "seen",
            Value::Array(vec![
                Value::DateTime(9_000),
                Value::String("x".into()),
                Value::DateTime(4_000),
            ]),
        )]);
        assert_eq!(p.expiry_ms(&arr), Some(14_000));
        assert_eq!(p.expiry_ms(&doc(&[("seen", Value::Int64(5))])), None);
        assert_eq!(p.expiry_ms(&doc(&[])), None);
        let mut both = arr.clone();
        both.insert(EXPIRES_AT, Value::DateTime(12_000));
        assert_eq!(p.expiry_ms(&both), Some(12_000));
        // Fan-out over an array of objects, as the index entries do.
        let nested = Expiry {
            ttl: TtlOptions::default(),
            indexes: vec![index("s.at", 0)],
        };
        let d = doc(&[(
            "s",
            Value::Array(vec![
                Value::Object(doc(&[("at", Value::DateTime(7))])),
                Value::Object(doc(&[("at", Value::DateTime(3))])),
            ]),
        )]);
        assert_eq!(nested.expiry_ms(&d), Some(3));
        assert!(nested.expired(&d, Timestamp::new(3_000_000, 0)));
        assert!(!nested.expired(&d, Timestamp::new(2_999_999, 0)));
    }

    #[test]
    fn tc_ttl_001_reached_at_the_expiry_instant() {
        assert!(!reached(5, Timestamp::new(4_999_999, 9)));
        assert!(reached(5, Timestamp::new(5_000_000, 0)));
        assert!(reached(-1, Timestamp::new(0, 0)));
    }

    #[test]
    fn expiry_entries_sort_by_time_and_parse_back() {
        let prefix = vec![3, 0, 0, 0, 0, 7, 0, 0, 0, 9, b'I', 0, 0, 0, 0];
        let mut a = prefix.clone();
        a.extend_from_slice(
            &encode_key(&[(Some(&Value::DateTime(5)), Direction::Ascending)]).unwrap(),
        );
        rustegon_doc::keyenc::encode_element(&mut a, Some(&Value::Int64(1)), Direction::Ascending)
            .unwrap();
        assert_eq!(parse_entry(prefix.len(), &a).unwrap(), (5, Value::Int64(1)));
        assert!(a.as_slice() < entry_bound(&prefix, 6).unwrap().as_slice());
        assert!(a.as_slice() >= entry_bound(&prefix, 5).unwrap().as_slice());
    }
}
