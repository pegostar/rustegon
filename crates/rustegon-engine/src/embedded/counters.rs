// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Document counters (FR-CNT-001; data-model.md §10, storage-engine.md §8; *Provisional*
//! PD-282).
//!
//! - **Storage.** Counter `name` of a document lives at `document key ‖ 'C' ‖ enc(name)`
//!   (keyspace v1, data-model.md §3.2): in the document's own span, so it moves with the
//!   document across ranges. Each increment is an MVCC **merge operand**
//!   (`MergeOperand::CounterDelta`), never a read-modify-write.
//! - **No conflicts between increments.** An increment reads the document (it must exist and
//!   not be expired) but never the counter: concurrent increments of one counter only write it,
//!   so none of them can invalidate another's reads. A writer waiting on another's intent is
//!   pushed above its commit and still commits; the read refresh succeeds because the counter
//!   is not in its read set. The value is the sum of the operands over the newest base,
//!   computed in i128 at read time; outside i64 the read fails with `RGN-1009` while increments
//!   keep succeeding (ADR-022).
//! - **Lifetime.** Deleting the document deletes its counters in the same transaction (the
//!   shared delete path, `embedded/write.rs`); replacing it keeps them. Deleting one counter
//!   writes a tombstone, so a later increment starts again from zero.
//! - **Scans.** Counter keys share the document span: every scan of it keeps only the keys
//!   that end with the `_id` element (`keyspace::is_document_key`).

use rustegon_catalog::CollectionDescriptor;
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Value,
    keyenc::{Direction, decode_element},
    keyspace::{COUNTER_SUFFIX, document_counter_key},
};
use rustegon_mvcc::VersionValue;
use rustegon_storage::merge::MergeOperand;
use rustegon_txn::Txn;

use super::{
    Body, EmbeddedDb, doc_key, existing_collection_leased, not_found_doc, prefix_end, read_doc,
};

/// Longest counter name in bytes (the field-name limit of data-model.md §2.2).
const MAX_NAME_BYTES: usize = 1024;

pub(super) fn check_name(name: &str) -> Result<(), Error> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("a counter name has 1 to {MAX_NAME_BYTES} bytes"),
        ));
    }
    Ok(())
}

/// The value of a counter read through MVCC (operands already merged), `RGN-5002` for bytes
/// that are not a counter.
pub(super) fn counter_value(bytes: &[u8]) -> Result<i64, Error> {
    match MergeOperand::decode(bytes) {
        Ok(MergeOperand::CounterDelta(v)) => Ok(v),
        _ => Err(Error::new(
            ErrorCode::StorageCorruption,
            "counter key holds no counter value",
        )),
    }
}

/// `[start, end)` of the counters of the document with key `doc`.
fn counter_span(doc: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut start = doc.to_vec();
    start.push(COUNTER_SUFFIX);
    let end = prefix_end(&start)
        .ok_or_else(|| Error::new(ErrorCode::Internal, "unbounded counter span"))?;
    Ok((start, end))
}

/// The name encoded in a counter key under the document key of length `doc_len`.
pub(super) fn counter_name(doc_len: usize, key: &[u8]) -> Result<String, Error> {
    match key
        .get(doc_len + 1..)
        .map(|rest| decode_element(rest, Direction::Ascending))
    {
        Some(Ok((Some(Value::String(name)), _))) => Ok(name),
        _ => Err(Error::new(
            ErrorCode::StorageCorruption,
            "malformed counter key",
        )),
    }
}

/// Every counter of the document with key `doc`, in name order.
fn all_counters(txn: &mut Txn, doc: &[u8]) -> Body<Vec<(String, i64)>> {
    let (start, end) = req!(counter_span(doc));
    let mut out = Vec::new();
    for (key, value) in txn.scan(&start, &end, usize::MAX)? {
        out.push((
            req!(counter_name(doc.len(), &key)),
            req!(counter_value(&value)),
        ));
    }
    Ok(Ok(out))
}

/// Deletes every counter of the document with key `doc` (the document is being deleted).
pub(super) fn delete_counters(txn: &mut Txn, doc: &[u8]) -> Body<()> {
    let (start, end) = req!(counter_span(doc));
    // shortcut: the scan merges each value, so a counter outside i64 fails the delete with
    // RGN-1009 (delete that counter first, `delete_counter`); a key-only MVCC scan would lift
    // it (PD-282).
    for (key, _) in txn.scan(&start, &end, usize::MAX)? {
        txn.delete(&key)?;
    }
    Ok(Ok(()))
}

/// The collection and document key of an existing, unexpired document, or the request error.
fn target(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    id: &Value,
) -> Body<(CollectionDescriptor, Vec<u8>)> {
    let Some(coll) = req!(existing_collection_leased(txn, database, collection)?) else {
        return Ok(Err(not_found_doc(collection)));
    };
    if req!(read_doc(txn, &coll, id)?).is_none() {
        return Ok(Err(not_found_doc(collection)));
    }
    let key = req!(doc_key(&coll, id));
    Ok(Ok((coll, key)))
}

/// [`EmbeddedDb::increment_counter`] in `txn` (also behind `INCREMENT COUNTER`).
pub(super) fn increment_in(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    id: &Value,
    name: &str,
    delta: i64,
) -> Body<()> {
    req!(check_name(name));
    let (_, doc) = req!(target(txn, database, collection, id)?);
    txn.write(
        &document_counter_key(&doc, name),
        &VersionValue::MergeOperand(MergeOperand::CounterDelta(delta).encode().into()),
    )?;
    Ok(Ok(()))
}

/// [`EmbeddedDb::get_counters`] in `txn` (also behind `GET COUNTERS`).
pub(super) fn get_counters_in(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    id: &Value,
    names: &[&str],
) -> Body<Vec<(String, Option<i64>)>> {
    let (_, doc) = req!(target(txn, database, collection, id)?);
    if names.is_empty() {
        let all = req!(all_counters(txn, &doc)?);
        return Ok(Ok(all.into_iter().map(|(n, v)| (n, Some(v))).collect()));
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let value = match txn.get(&document_counter_key(&doc, name))? {
            Some(bytes) => Some(req!(counter_value(&bytes))),
            None => None,
        };
        out.push(((*name).to_owned(), value));
    }
    Ok(Ok(out))
}

/// [`EmbeddedDb::delete_counter`] in `txn` (also behind `DELETE COUNTER`, PD-320).
pub(super) fn delete_counter_in(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    id: &Value,
    name: &str,
) -> Body<bool> {
    req!(check_name(name));
    let (_, doc) = req!(target(txn, database, collection, id)?);
    let key = document_counter_key(&doc, name);
    let existed = match txn.get(&key) {
        Ok(v) => v.is_some(),
        // A value outside i64 exists all the same and must stay deletable.
        Err(e) if e.code() == ErrorCode::CounterOverflow => true,
        Err(e) => return Err(e),
    };
    if existed {
        txn.delete(&key)?;
    }
    Ok(Ok(existed))
}

/// The values of counters `names` of the document `id` of `coll`, which the caller has just
/// read in `txn` (the `counter(name)` projection, PD-321): `None` for a counter never
/// incremented.
pub(super) fn counter_values_in(
    txn: &mut Txn,
    coll: &CollectionDescriptor,
    id: &Value,
    names: &[String],
) -> Body<Vec<Option<i64>>> {
    let doc = req!(doc_key(coll, id));
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        out.push(match txn.get(&document_counter_key(&doc, name))? {
            Some(bytes) => Some(req!(counter_value(&bytes))),
            None => None,
        });
    }
    Ok(Ok(out))
}

impl EmbeddedDb {
    /// Adds `delta` (negative decrements) to counter `name` of document `id`, creating the
    /// counter at 0 (FR-CNT-001). Never conflicts with other increments (module docs) and
    /// never fails for overflow (`RGN-1009` is reported at read).
    ///
    /// # Errors
    /// `RGN-1030` (database, collection or document missing or expired), `RGN-1001` (name
    /// empty or too long), transaction errors.
    pub fn increment_counter(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        name: &str,
        delta: i64,
    ) -> Result<(), Error> {
        check_name(name)?;
        self.run(|txn| increment_in(txn, database, collection, id, name, delta))
    }

    /// The counters `names` of document `id` (`None` for a counter never incremented or
    /// deleted), or every counter of it in name order when `names` is empty.
    ///
    /// # Errors
    /// `RGN-1030` (database, collection or document missing or expired), `RGN-1009` (a value
    /// outside i64), transaction errors.
    pub fn get_counters(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        names: &[&str],
    ) -> Result<Vec<(String, Option<i64>)>, Error> {
        self.run(|txn| get_counters_in(txn, database, collection, id, names))
    }

    /// Deletes counter `name` of document `id`; `false` if it did not exist.
    ///
    /// # Errors
    /// `RGN-1030` (database, collection or document missing or expired), transaction errors.
    pub fn delete_counter(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        name: &str,
    ) -> Result<bool, Error> {
        self.run(|txn| delete_counter_in(txn, database, collection, id, name))
    }
}
