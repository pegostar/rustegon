// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Document revisions (FR-REV-001/002; data-model.md §11, database-engine.md §3 step 5;
//! *Provisional* PD-283).
//!
//! - **Recording.** In a collection with revisions on, every replace (also the one behind
//!   `UPDATE`) and every delete (also a TTL delete) writes the **previous** version, as stored
//!   (system fields included), at `R ‖ enc(_id) ‖ enc(timestamp of that version, descending)`
//!   in the same transaction, through the shared write path (`embedded/write.rs`). The
//!   timestamp is the one encoded in the version's `_rev`, so a revision is addressed by the
//!   `_rev` it had and revisions of a document sort newest first.
//! - **Retention.** In the same transaction the document's revisions beyond `maxRevisions`
//!   and those superseded longer than `maxAge` ago (PD-283) are deleted; the
//!   `revisions_prune` pass ([`EmbeddedDb::prune_revisions`], hourly in `rustegond`) applies
//!   `maxAge` to documents nobody writes. A delete with `purgeOnDelete` deletes every revision
//!   of the document instead of adding one; without it they stay in the revision bin.
//! - **Reading.** [`EmbeddedDb::revisions`], [`EmbeddedDb::revision`],
//!   [`EmbeddedDb::deleted_revisions`] (the bin: newest revision of each document that has
//!   revisions but no live version) and [`EmbeddedDb::revert`], which writes the revision's
//!   content as a new version (an insert when the document is deleted), so the version it
//!   replaces becomes a revision in turn.
//!
//! Revisions are ordinary MVCC writes of the transaction that changes the document: they commit
//! or abort with it and are as durable as it is.

use rustegon_catalog::{CollectionDescriptor, RevisionOptions};
use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    keyenc::{Direction, decode_element, encode_element},
    keyspace::{Family, family_prefix, revision_key},
    limits::validate_user_document,
    rdoc,
};
use rustegon_mvcc::Timestamp;
use rustegon_txn::Txn;

use super::{
    Body, EmbeddedDb, NANOS_PER_MILLI, REV, decode_rev, existing_collection, not_found_doc,
    prefix_end, read_doc,
};

/// Revisions deleted per transaction by [`EmbeddedDb::prune_revisions`].
const PRUNE_BATCH: usize = 1000;

pub(super) fn to_doc_ts(ts: Timestamp) -> rustegon_doc::value::Timestamp {
    rustegon_doc::value::Timestamp {
        wall: ts.wall,
        logical: ts.logical,
    }
}

/// The version timestamp of a stored document, from its `_rev`.
pub(super) fn version_of(doc: &Document) -> Result<Timestamp, Error> {
    match doc.get(REV) {
        Some(Value::String(rev)) => decode_rev(rev).map(|(ts, _)| ts).ok_or_else(|| {
            Error::new(
                ErrorCode::StorageCorruption,
                "stored document with a malformed _rev",
            )
        }),
        _ => Err(Error::new(
            ErrorCode::StorageCorruption,
            "stored document without _rev",
        )),
    }
}

/// `[start, end)` of the revisions of document `id`.
fn id_span(coll: &CollectionDescriptor, id: &Value) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut start = family_prefix(coll.database_id, coll.id, Family::Revision);
    encode_element(&mut start, Some(id), Direction::Ascending)?;
    let end = prefix_end(&start)
        .ok_or_else(|| Error::new(ErrorCode::Internal, "unbounded revision span"))?;
    Ok((start, end))
}

/// `[start, end)` of every revision of `coll`.
fn collection_span(coll: &CollectionDescriptor) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let start = family_prefix(coll.database_id, coll.id, Family::Revision);
    let end = prefix_end(&start)
        .ok_or_else(|| Error::new(ErrorCode::Internal, "unbounded revision span"))?;
    Ok((start, end))
}

/// `(_id, version timestamp, length of the _id part)` of a revision key of `coll`.
fn parse_key(coll: &CollectionDescriptor, key: &[u8]) -> Result<(Value, Timestamp, usize), Error> {
    let corrupt = || Error::new(ErrorCode::StorageCorruption, "malformed revision key");
    let prefix = family_prefix(coll.database_id, coll.id, Family::Revision).len();
    let rest = key.get(prefix..).ok_or_else(corrupt)?;
    let (id, n) = decode_element(rest, Direction::Ascending)?;
    let (ts, _) = decode_element(rest.get(n..).ok_or_else(corrupt)?, Direction::Descending)?;
    match (id, ts) {
        (Some(id), Some(Value::Timestamp(t))) => {
            Ok((id, Timestamp::new(t.wall, t.logical), prefix + n))
        }
        _ => Err(corrupt()),
    }
}

/// The oldest version timestamp `max_age_secs` keeps at `now`.
fn age_floor(now: Timestamp, max_age_secs: u64) -> Timestamp {
    let age = max_age_secs
        .saturating_mul(1_000)
        .saturating_mul(NANOS_PER_MILLI);
    Timestamp::new(now.wall.saturating_sub(age), 0)
}

/// Records `old`, the version of `id` being replaced or deleted (module docs), and applies the
/// retention of `coll`. No-op with revisions off.
pub(super) fn record(
    txn: &mut Txn,
    coll: &CollectionDescriptor,
    id: &Value,
    old: &Document,
    deleting: bool,
) -> Body<()> {
    let Some(cfg) = coll.options.revisions else {
        return Ok(Ok(()));
    };
    let (start, end) = req!(id_span(coll, id));
    if deleting && cfg.purge_on_delete {
        for (key, _) in txn.scan(&start, &end, usize::MAX)? {
            txn.delete(&key)?;
        }
        return Ok(Ok(()));
    }
    let ts = req!(version_of(old));
    let key = req!(revision_key(coll.database_id, coll.id, id, to_doc_ts(ts)));
    txn.put(&key, req!(rdoc::encode(old).map_err(Error::from)))?;
    req!(retain(txn, &cfg, &start, &end)?);
    Ok(Ok(()))
}

/// Deletes the revisions in `[start, end)` (one document, newest first) beyond `max_revisions`
/// or older than `max_age`.
fn retain(txn: &mut Txn, cfg: &RevisionOptions, start: &[u8], end: &[u8]) -> Body<()> {
    let now = txn.read_ts();
    let floor = cfg.max_age_secs.map(|s| age_floor(now, s));
    let max = usize::try_from(cfg.max_revisions).unwrap_or(usize::MAX);
    let rows = txn.scan(start, end, usize::MAX)?;
    // A revision's age counts from when it was superseded (PD-283): the timestamp of the next
    // newer version, i.e. of the previous row (newest first), or now for the newest one.
    let mut superseded = now;
    for (i, (key, _)) in rows.iter().enumerate() {
        // The timestamp element follows the `_id` element.
        let ts = match decode_element(&key[start.len()..], Direction::Descending) {
            Ok((Some(Value::Timestamp(t)), _)) => Timestamp::new(t.wall, t.logical),
            _ => {
                return Ok(Err(Error::new(
                    ErrorCode::StorageCorruption,
                    "malformed revision key",
                )));
            }
        };
        let too_old = floor.is_some_and(|f| superseded < f);
        if i >= max || too_old {
            txn.delete(key)?;
        }
        superseded = ts;
    }
    Ok(Ok(()))
}

/// [`EmbeddedDb::revisions`] in `txn` (also behind `GET REVISIONS`).
pub(super) fn revisions_in(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    id: &Value,
    limit: Option<usize>,
) -> Body<Vec<Document>> {
    let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
        return Ok(Err(not_found_doc(collection)));
    };
    let (start, end) = req!(id_span(&coll, id));
    let mut out = Vec::new();
    for (_, bytes) in txn.scan(&start, &end, limit.unwrap_or(usize::MAX))? {
        out.push(req!(rdoc::decode(&bytes).map_err(Error::from)));
    }
    Ok(Ok(out))
}

/// [`EmbeddedDb::revision`] in `txn` (also behind `GET REVISION`).
pub(super) fn revision_in(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    id: &Value,
    rev: &str,
) -> Body<Option<Document>> {
    let (ts, _) = req!(decode_rev(rev).ok_or_else(|| invalid_rev(rev)));
    let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
        return Ok(Err(not_found_doc(collection)));
    };
    let key = req!(revision_key(coll.database_id, coll.id, id, to_doc_ts(ts)));
    Ok(match txn.get(&key)? {
        Some(bytes) => rdoc::decode(&bytes).map(Some).map_err(Error::from),
        None => Ok(None),
    })
}

/// [`EmbeddedDb::deleted_revisions`] in `txn` (also behind `LIST DELETED REVISIONS`).
pub(super) fn deleted_revisions_in(
    txn: &mut Txn,
    database: &str,
    collection: &str,
) -> Body<Vec<Document>> {
    let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
        return Ok(Err(not_found_doc(collection)));
    };
    let (start, end) = req!(collection_span(&coll));
    let mut out = Vec::new();
    let mut last: Option<Vec<u8>> = None;
    for (key, bytes) in txn.scan(&start, &end, usize::MAX)? {
        let (id, _, id_end) = req!(parse_key(&coll, &key));
        // Keys of one `_id` are adjacent, newest first: only the first one counts.
        if last.as_deref() == Some(&key[..id_end]) {
            continue;
        }
        last = Some(key[..id_end].to_vec());
        if req!(read_doc(txn, &coll, &id)?).is_none() {
            out.push(req!(rdoc::decode(&bytes).map_err(Error::from)));
        }
    }
    Ok(Ok(out))
}

impl EmbeddedDb {
    /// The revisions of document `id`, newest first, at most `limit` (FR-REV-002). Each is the
    /// stored version it was, `_rev` included; the current version is not a revision. Works
    /// for a deleted document while its revisions are kept (the revision bin).
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), transaction errors.
    pub fn revisions(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        limit: Option<usize>,
    ) -> Result<Vec<Document>, Error> {
        self.run(|txn| revisions_in(txn, database, collection, id, limit))
    }

    /// The revision of document `id` whose `_rev` is `rev`, `None` if there is none.
    ///
    /// # Errors
    /// `RGN-1001` (`rev` is not a `_rev`), `RGN-1030` (database or collection missing),
    /// transaction errors.
    pub fn revision(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        rev: &str,
    ) -> Result<Option<Document>, Error> {
        decode_rev(rev).ok_or_else(|| invalid_rev(rev))?;
        self.run(|txn| revision_in(txn, database, collection, id, rev))
    }

    /// Writes the content of revision `rev` of document `id` as its new version (FR-REV-002):
    /// a replace of the current version (which becomes a revision) or, for a deleted
    /// document, an insert. Returns the stored document, with a new `_rev`.
    ///
    /// # Errors
    /// `RGN-1001` (`rev` malformed), `RGN-1030` (collection or revision missing), the errors
    /// of the write (validator, unique indexes), transaction errors.
    pub fn revert(
        &self,
        database: &str,
        collection: &str,
        id: &Value,
        rev: &str,
    ) -> Result<Document, Error> {
        decode_rev(rev).ok_or_else(|| invalid_rev(rev))?;
        self.run(|txn| self.revert_in(txn, database, collection, id, rev))
            .map(|(doc, _)| doc)
    }

    /// [`EmbeddedDb::revert`] in `txn` (also behind `REVERT`). `true` when it inserted (the
    /// document was deleted).
    pub(super) fn revert_in(
        &self,
        txn: &mut Txn,
        database: &str,
        collection: &str,
        id: &Value,
        rev: &str,
    ) -> Body<(Document, bool)> {
        let (ts, _) = req!(decode_rev(rev).ok_or_else(|| invalid_rev(rev)));
        let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
            return Ok(Err(not_found_doc(collection)));
        };
        let key = req!(revision_key(coll.database_id, coll.id, id, to_doc_ts(ts)));
        let Some(bytes) = txn.get(&key)? else {
            return Ok(Err(Error::new(
                ErrorCode::NotFound,
                format!("revision {rev} not found"),
            )
            .with_detail("kind", "revision")));
        };
        let mut content = req!(rdoc::decode(&bytes).map_err(Error::from));
        // The server-maintained fields are recomputed by the write.
        for f in [REV, super::CREATED_AT, super::UPDATED_AT] {
            content.remove(f);
        }
        req!(validate_user_document(&content).map_err(Error::from));
        match req!(read_doc(txn, &coll, id)?) {
            Some(current) => Ok(self
                .replace_in(txn, &coll, id, &current, &content)?
                .map(|d| (d, false))),
            None => Ok(self
                .insert_in(txn, database, collection, &content, id)?
                .map(|d| (d, true))),
        }
    }

    /// The revision bin of `database.collection` (FR-REV-002): for every document that has
    /// revisions and no live version, its newest revision, in `_id` order.
    ///
    /// # Errors
    /// `RGN-1030` (database or collection missing), transaction errors.
    pub fn deleted_revisions(
        &self,
        database: &str,
        collection: &str,
    ) -> Result<Vec<Document>, Error> {
        self.run(|txn| deleted_revisions_in(txn, database, collection))
    }

    /// The `revisions_prune` pass (database-engine.md §7): in every collection with a revision
    /// `maxAge`, deletes the revisions older than it, in transactions of at most 1000. Returns
    /// how many were deleted.
    ///
    /// # Errors
    /// Transaction errors; batches committed before the error stay.
    pub fn prune_revisions(&self) -> Result<u64, Error> {
        let mut deleted = 0u64;
        for database in self.list_databases()? {
            for coll in self.list_collections(&database.name)? {
                if coll
                    .options
                    .revisions
                    .and_then(|r| r.max_age_secs)
                    .is_none()
                {
                    continue;
                }
                let mut from: Option<Vec<u8>> = None;
                loop {
                    let (n, next) = self
                        .run(|txn| prune_batch(txn, &database.name, &coll.name, from.as_deref()))?;
                    deleted += n;
                    match next {
                        Some(k) => from = Some(k),
                        None => break,
                    }
                }
            }
        }
        Ok(deleted)
    }
}

/// One `revisions_prune` transaction from `from` on: revisions deleted and where to resume.
fn prune_batch(
    txn: &mut Txn,
    database: &str,
    collection: &str,
    from: Option<&[u8]>,
) -> Body<(u64, Option<Vec<u8>>)> {
    let Some(coll) = req!(existing_collection(txn, database, collection)?) else {
        return Ok(Ok((0, None)));
    };
    let Some(max_age) = coll.options.revisions.and_then(|r| r.max_age_secs) else {
        return Ok(Ok((0, None)));
    };
    let floor = age_floor(txn.read_ts(), max_age);
    let (start, end) = req!(collection_span(&coll));
    // As in `retain`: age from the successor's timestamp (the previous key of the same `_id`,
    // newest first), for the newest revision the live version's, or for a deleted document
    // its own (the deletion time is not stored). A batch starting inside a document's
    // revisions takes the live version as successor: later, so it only keeps more.
    let start = from.map_or(start, <[u8]>::to_vec);
    let rows = txn.scan(&start, &end, PRUNE_BATCH)?;
    let resume = (rows.len() == PRUNE_BATCH).then(|| {
        rows.last().map(|(k, _)| {
            let mut next = k.clone();
            next.push(1);
            next
        })
    });
    let mut deleted = 0;
    let mut previous: Option<(Vec<u8>, Timestamp)> = None;
    for (key, _) in &rows {
        let (id, ts, id_end) = req!(parse_key(&coll, key));
        let superseded = match &previous {
            Some((p, t)) if p.as_slice() == &key[..id_end] => *t,
            _ => match req!(read_doc(txn, &coll, &id)?) {
                Some(live) => req!(version_of(&live)),
                None => ts,
            },
        };
        if superseded < floor {
            txn.delete(key)?;
            deleted += 1;
        }
        previous = Some((key[..id_end].to_vec(), ts));
    }
    Ok(Ok((deleted, resume.flatten())))
}

fn invalid_rev(rev: &str) -> Error {
    Error::new(ErrorCode::InvalidArgument, format!("not a _rev: {rev:?}"))
}
