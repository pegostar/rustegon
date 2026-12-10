// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Keyspace layout v1 (data-model.md §3.2, byte-exact; DEC-017, NFR-MNT-004).
//!
//! ```text
//! user   0x03 tenant(0x00) db_id(u32 BE) coll_id(u32 BE) family(u8 ASCII) …
//! system 0x02 …
//! local  0x01 'r' range_id(u64 BE) tag(u8) …  |  0x01 'k' anchor … 't' txn_id(16)
//! ```
//! Builders here cover the user namespace; the local and system namespaces belong to the range
//! and catalog crates, which use the prefix constants below. Every component that can follow a
//! complete logical key starts with a non-zero byte (family tags, `'C'`, §3.1 elements), which
//! `rustegon-mvcc`'s `0x00` separator relies on (§3.2).

use twox_hash::XxHash3_64;

use crate::{
    error::DocResult,
    keyenc::{Direction, encode_element},
    value::{Timestamp, Value},
};

/// Namespace byte of range-local keys.
pub const NS_LOCAL: u8 = 0x01;
/// Namespace byte of system keys (`/sys`: catalog, settings, sequences).
pub const NS_SYSTEM: u8 = 0x02;
/// Namespace byte of user data.
pub const NS_USER: u8 = 0x03;
/// The default (and in 1.0 only) tenant (DEC-017).
pub const DEFAULT_TENANT: u8 = 0x00;
/// Local sub-prefix of range-id-local keys (`0x01 'r'`).
pub const LOCAL_RANGE_ID: u8 = b'r';
/// Local sub-prefix of transaction records (`0x01 'k'`).
pub const LOCAL_TXN_RECORD: u8 = b'k';
/// Separator before the transaction id of a transaction-record key.
pub const LOCAL_TXN_ID_TAG: u8 = b't';
/// Suffix separating a document key from a counter name.
pub const COUNTER_SUFFIX: u8 = b'C';

/// Key families of a collection (§3.2, ASCII bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Family {
    /// `D` documents.
    Document = b'D',
    /// `C` (reserved family byte; document counters are a suffix of the document key).
    Counter = b'C',
    /// `I` non-unique secondary index entries.
    Index = b'I',
    /// `U` unique index entries.
    Unique = b'U',
    /// `F` full-text postings.
    FullText = b'F',
    /// `G` geo index entries.
    Geo = b'G',
    /// `R` revisions.
    Revision = b'R',
    /// `T` table rows.
    Table = b'T',
    /// `B` time-series buckets.
    Bucket = b'B',
    /// `M` map-reduce aggregate rows.
    MapReduce = b'M',
}

/// Whether the shard key is hashed, i.e. whether `hash16` is present (§3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardHash {
    /// Hashed shard key (the default for document collections, FR-SHD-002).
    Hashed,
    /// Range-sharded: no `hash16`.
    Unhashed,
}

/// `hash16` of an encoded shard key: the top two bytes of `xxh3_64` (seed 0), i.e. bytes 0–1 of
/// the hash in big-endian order (65 536 buckets).
#[must_use]
pub fn hash16(encoded_shard_key: &[u8]) -> u16 {
    // Truncation to the top 16 bits is the definition.
    #[allow(clippy::cast_possible_truncation)]
    let h = (XxHash3_64::oneshot(encoded_shard_key) >> 48) as u16;
    h
}

/// `0x03 tenant db_id coll_id family`.
#[must_use]
pub fn family_prefix(db_id: u32, coll_id: u32, family: Family) -> Vec<u8> {
    let mut k = Vec::with_capacity(16);
    k.push(NS_USER);
    k.push(DEFAULT_TENANT);
    k.extend_from_slice(&db_id.to_be_bytes());
    k.extend_from_slice(&coll_id.to_be_bytes());
    k.push(family as u8);
    k
}

/// Document key: family prefix `D`, `hash16(_id element)` if hashed, then the `_id` element.
///
/// # Errors
/// As [`crate::keyenc::encode_element`] (e.g. `counter` ids).
pub fn document_key(db_id: u32, coll_id: u32, shard: ShardHash, id: &Value) -> DocResult<Vec<u8>> {
    let mut id_enc = Vec::new();
    encode_element(&mut id_enc, Some(id), Direction::Ascending)?;
    let mut k = family_prefix(db_id, coll_id, Family::Document);
    if shard == ShardHash::Hashed {
        k.extend_from_slice(&hash16(&id_enc).to_be_bytes());
    }
    k.extend_from_slice(&id_enc);
    Ok(k)
}

/// Document counter key: document key ‖ `'C'` ‖ counter name as a string element.
#[must_use]
pub fn document_counter_key(document_key: &[u8], counter: &str) -> Vec<u8> {
    let mut k = document_key.to_vec();
    k.push(COUNTER_SUFFIX);
    // A string element never fails to encode.
    let _ = encode_element(
        &mut k,
        Some(&Value::String(counter.to_owned())),
        Direction::Ascending,
    );
    k
}

/// Suffix of the delete-reason key of a document (§3.2 `E`).
pub const DELETE_REASON_SUFFIX: u8 = b'E';

/// Delete-reason key of a document: document key ‖ `'E'` (§3.2; data-model.md §9, PD-337).
/// Only ever written as a tombstone, in the transaction of a TTL delete: its version at the
/// delete's commit timestamp is what gives the change event `reason: "ttl"`. No read sees a
/// tombstone, and MVCC GC removes it with the history it annotates.
#[must_use]
pub fn delete_reason_key(document_key: &[u8]) -> Vec<u8> {
    let mut k = document_key.to_vec();
    k.push(DELETE_REASON_SUFFIX);
    k
}

/// Whether `key`, a key of the document family of a collection with shard hashing `shard`, is
/// a document's own key, not a key nested under one (a counter, §3.2): nothing follows its
/// `_id` element. Scans of the document span keep only these.
#[must_use]
pub fn is_document_key(key: &[u8], shard: ShardHash) -> bool {
    // ns, tenant, db_id, coll_id, family, then `hash16` when hashed.
    let offset = 11 + if shard == ShardHash::Hashed { 2 } else { 0 };
    key.get(offset..)
        .map(|rest| crate::keyenc::decode_element(rest, Direction::Ascending))
        .is_some_and(|r| r.is_ok_and(|(_, n)| offset + n == key.len()))
}

/// Length of a database boundary `0x03 ‖ tenant ‖ db_id` (§3.2).
const DATABASE_BOUNDARY_LEN: usize = 6;
/// Length of a collection boundary `0x03 ‖ tenant ‖ db_id ‖ coll_id` (§3.2).
const COLLECTION_BOUNDARY_LEN: usize = 10;
/// Length of a family prefix `… ‖ family` (§3.2).
const FAMILY_PREFIX_LEN: usize = 11;

/// Whether `key` may cut two ranges in a collection whose shard hashing is `shard`
/// (distributed-architecture.md §4 "Forbidden split points"; PD-451, PD-540): a database or
/// collection boundary of the user namespace (the pre-split's keys, replication.md §2), a
/// document key of the `D` family (nothing follows its `_id` element), or, hashed, the start
/// of a `hash16` bucket of the `D` family (`… 'D' ‖ hash16`).
///
/// Why these and nothing else: the engine keys of a logical key `K` (meta slot, versions `K ‖
/// 0x00 …`, intent) sort between `K` and the next key not prefixed by `K`, and no logical key
/// continues another with `0x00` (§3.2), so any logical key keeps every engine key of every
/// logical key on one side. A document's family (its counters `K ‖ 'C' …`, its delete reason
/// `K ‖ 'E'`) sorts after `K` and before the next document: cutting at `K` itself keeps them
/// together, cutting at one of them or between them would not. A bucket start is above every
/// key of the lower buckets and below every key of its own, whole documents only; in an
/// unhashed collection the same bytes are the start of an `_id` element, whose document may
/// be a strict prefix of them with its counters on the other side, so it is refused there.
#[must_use]
pub fn is_valid_split_in(key: &[u8], shard: ShardHash) -> bool {
    if is_namespace_boundary(key) {
        return true;
    }
    if key.len() <= FAMILY_PREFIX_LEN
        || key[0] != NS_USER
        || key[1] != DEFAULT_TENANT
        || key[FAMILY_PREFIX_LEN - 1] != Family::Document as u8
    {
        return false;
    }
    let bucket_start = shard == ShardHash::Hashed && key.len() == FAMILY_PREFIX_LEN + 2;
    bucket_start || is_document_key(key, shard)
}

/// [`is_valid_split_in`] without knowing the collection's shard hashing: valid under one of
/// the two readings. The cluster's last check before a split is logged (it does not know the
/// collections); whoever chooses a split key inside a collection (split queue, `ALTER
/// COLLECTION … SPLIT AT`) knows its hashing and uses [`is_valid_split_in`] (PD-540).
#[must_use]
pub fn is_valid_split(key: &[u8]) -> bool {
    is_valid_split_in(key, ShardHash::Hashed) || is_valid_split_in(key, ShardHash::Unhashed)
}

/// A database or collection boundary of the user namespace (6 or 10 bytes).
fn is_namespace_boundary(key: &[u8]) -> bool {
    matches!(key.len(), DATABASE_BOUNDARY_LEN | COLLECTION_BOUNDARY_LEN)
        && key[0] == NS_USER
        && key[1] == DEFAULT_TENANT
}

/// Non-unique secondary index entry: prefix `I` ‖ `index_id` (u32 BE) ‖ index key ‖ `_id`.
///
/// # Errors
/// As [`crate::keyenc::encode_element`].
pub fn index_entry_key(
    db_id: u32,
    coll_id: u32,
    index_id: u32,
    index_key: &[u8],
    id: &Value,
) -> DocResult<Vec<u8>> {
    let mut k = unique_index_key(db_id, coll_id, index_id, index_key);
    k[10] = Family::Index as u8;
    encode_element(&mut k, Some(id), Direction::Ascending)?;
    Ok(k)
}

/// Unique index entry: prefix `U` ‖ `index_id` (u32 BE) ‖ index key (value = `_id`).
#[must_use]
pub fn unique_index_key(db_id: u32, coll_id: u32, index_id: u32, index_key: &[u8]) -> Vec<u8> {
    let mut k = family_prefix(db_id, coll_id, Family::Unique);
    k.extend_from_slice(&index_id.to_be_bytes());
    k.extend_from_slice(index_key);
    k
}

/// Revision key: prefix `R` ‖ `_id` element ‖ revision timestamp element, descending (newest
/// first).
///
/// # Errors
/// As [`crate::keyenc::encode_element`].
pub fn revision_key(db_id: u32, coll_id: u32, id: &Value, rev: Timestamp) -> DocResult<Vec<u8>> {
    let mut k = family_prefix(db_id, coll_id, Family::Revision);
    encode_element(&mut k, Some(id), Direction::Ascending)?;
    encode_element(&mut k, Some(&Value::Timestamp(rev)), Direction::Descending)?;
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_key_layout() {
        let id = Value::Int64(1);
        let k = document_key(7, 9, ShardHash::Unhashed, &id).unwrap();
        assert_eq!(
            k,
            [
                0x03, 0x00, 0, 0, 0, 7, 0, 0, 0, 9, b'D', 0x14, 0x80, 0x01, 20
            ]
        );
        let h = document_key(7, 9, ShardHash::Hashed, &id).unwrap();
        let expected_hash = hash16(&[0x14, 0x80, 0x01, 20]).to_be_bytes();
        assert_eq!(&h[11..13], &expected_hash);
        assert_eq!(&h[13..], &k[11..]);
        let c = document_counter_key(&h, "views");
        assert_eq!(c[h.len()], b'C');
        assert!(is_document_key(&h, ShardHash::Hashed));
        assert!(is_document_key(&k, ShardHash::Unhashed));
        assert!(!is_document_key(&c, ShardHash::Hashed));
        let i = index_entry_key(7, 9, 3, &[0x20, b'x', 0, 1], &id).unwrap();
        assert_eq!(&i[10..16], &[b'I', 0, 0, 0, 3, 0x20]);
    }

    /// PD-451: split keys keep a document and its family (counters, delete reason) together.
    #[test]
    fn fr_shd_001_split_points_never_cut_a_document_family() {
        let id = Value::String("order-17".into());
        for shard in [ShardHash::Hashed, ShardHash::Unhashed] {
            let doc = document_key(7, 9, shard, &id).unwrap();
            assert!(is_valid_split_in(&doc, shard), "{shard:?} document key");
            assert!(is_valid_split(&doc));
            // Inside the document's family: counters, delete reason, anything after the id.
            let counter = document_counter_key(&doc, "views");
            assert!(!is_valid_split_in(&counter, shard), "{shard:?} counter key");
            assert!(!is_valid_split_in(&delete_reason_key(&doc), shard));
            let mut past = doc.clone();
            past.push(0x01);
            assert!(!is_valid_split_in(&past, shard));
            // Truncated: inside the `_id` element.
            assert!(!is_valid_split_in(&doc[..doc.len() - 1], shard));
            // Other families are never cut.
            let rev = revision_key(
                7,
                9,
                &id,
                Timestamp {
                    wall: 1,
                    logical: 0,
                },
            )
            .unwrap();
            assert!(!is_valid_split_in(&rev, shard));
            let unique = unique_index_key(7, 9, 1, &[0x20, b'a']);
            assert!(!is_valid_split_in(&unique, shard));
        }
        // Database and collection boundaries (the pre-split's).
        let db = family_prefix(7, 9, Family::Document)[..6].to_vec();
        let coll = family_prefix(7, 9, Family::Document)[..10].to_vec();
        assert!(is_valid_split(&db) && is_valid_split(&coll));
        // A family prefix alone, other namespaces, another tenant.
        assert!(!is_valid_split(&family_prefix(7, 9, Family::Document)));
        assert!(!is_valid_split(&[0x02, b'm', 1, 2, 3, 4]));
        let mut tenant = db.clone();
        tenant[1] = 1;
        assert!(!is_valid_split(&tenant));
        assert!(!is_valid_split(&[]));
        // A hash16 bucket start: hashed collections only.
        let mut bucket = family_prefix(7, 9, Family::Document);
        bucket.extend([0x12, 0x34]);
        assert!(is_valid_split_in(&bucket, ShardHash::Hashed));
        assert!(!is_valid_split_in(&bucket, ShardHash::Unhashed));
    }
}
