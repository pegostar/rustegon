// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Persistent replica tombstones (PD-741, PD-700): the durable record that this store destroyed
//! its replica of a range, so a restart neither opens what is left of it nor forgets which
//! messages may create it again.
//!
//! **Why they exist (PD-741).** Destroying a replica drops its Raft log and hard state (term
//! and vote) from the log store, which syncs, and deletes its keys from the engine, which has
//! no WAL (a write is durable only once flushed). Before this module the log went first: a
//! power loss in between brought the replica back from the engine's last flush with its
//! applied state and membership but no log and no hard state, and the open took that for an
//! interrupted snapshot install, so the replica could vote a second time in a term it had
//! already voted in (two leaders of one term, divergent applies). Now the destruction is
//! ordered (`raft_replica` `admin` module, `destroy_range`):
//!
//! 1. one engine batch deletes the replica's keys and puts its tombstone; the engine is
//!    flushed: both are durable together, or neither is;
//! 2. only then is the group removed from the log store.
//!
//! A crash before (1) is durable reopens the old replica whole (its log and hard state are
//! still there: it votes as it would have). A crash between (1) and (2) leaves the tombstone
//! and the old log: the open finishes the destruction (drops the log, opens nothing). After
//! (2) nothing of the replica is left but the tombstone. So the engine never holds the state
//! of a replica whose log was dropped, unless a tombstone says it is gone.
//!
//! **Creating the replica again.** A removed replica may be created again by a leader's
//! message (`raft_replica` `replicas` module); before the new replica writes anything to the
//! log store its tombstone is deleted and the engine flushed, so a tombstone found at open
//! never stands for a live replica's log.
//!
//! **Where.** At the meta slot of `0x01 'r' 0 (u64 BE) 'g' range_id (u64 BE)`: under the
//! range-id-local area of range id 0, which no range has (range ids start at 1). That key lies
//! in no range's spans (`RangeDescriptor::spans`: range 1's records end at `0x01 'r'`, its
//! range-id-local keys start at `0x01 'r' 1`), so no snapshot clears it, no destruction of a
//! range deletes it, and no snapshot carries it to another node: it is this store's alone.
//! Readers of the range-id-local area match exact keys (`range_desc` descriptors, split-off
//! records) and skip it; `revert_to` keeps range-local meta keys.
//!
//! **Replica tombstone value v1** (persisted: changes only per implementation-rules.md §6;
//! fixture `tests/fixtures/formats/replica_tombstone/1/tombstone.bin`), big endian, 10 bytes:
//! `version u8 (= 1) ‖ kind u8 ‖ term u64`. `kind` 1: the range was merged away, never created
//! again (`term` 0); `kind` 2: the replica was removed, created again only for a leader's
//! message of `term` or later (0: any). Decoders refuse every other shape and never panic.

use rustegon_mvcc::{
    MvccError, ReplicaError, key::LOCAL_PREFIX, meta_key, replica::LOCAL_RANGE_ID_MARKER,
};
use rustegon_storage::{LsmEngine, WriteBatch};

/// Format version of a persisted replica tombstone.
pub const TOMBSTONE_FORMAT_VERSION: u8 = 1;
/// Tag of the tombstones under the range-id-local area of range id 0 (module docs).
pub const TOMBSTONE_TAG: u8 = b'g';
/// Encoded size of a replica tombstone v1.
pub const TOMBSTONE_ENCODED_LEN: usize = 1 + 1 + 8;

const KIND_MERGED: u8 = 1;
const KIND_REMOVED: u8 = 2;

/// Why a replica was destroyed, and so which messages may create it again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tombstone {
    /// The range was merged away: never created again (PD-670).
    Merged,
    /// The replica was removed: created again only for a leader's message of `term` or later
    /// (PD-700; 0 accepts any term).
    Removed {
        /// The lowest term of a message that may create the replica again.
        term: u64,
    },
}

fn corrupt() -> ReplicaError {
    MvccError::Corruption("replica tombstone".into()).into()
}

/// The logical prefix of every tombstone key: `0x01 'r' 0 'g'`.
fn logical_prefix() -> Vec<u8> {
    let mut key = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    key.extend(0u64.to_be_bytes());
    key.push(TOMBSTONE_TAG);
    key
}

/// The engine key of the tombstone of `range_id` (module docs).
#[must_use]
pub fn tombstone_key(range_id: u64) -> Vec<u8> {
    let mut key = logical_prefix();
    key.extend(range_id.to_be_bytes());
    meta_key(&key)
}

/// Encodes a tombstone (module docs).
#[must_use]
pub fn encode(tombstone: Tombstone) -> Vec<u8> {
    let (kind, term) = match tombstone {
        Tombstone::Merged => (KIND_MERGED, 0),
        Tombstone::Removed { term } => (KIND_REMOVED, term),
    };
    let mut out = Vec::with_capacity(TOMBSTONE_ENCODED_LEN);
    out.push(TOMBSTONE_FORMAT_VERSION);
    out.push(kind);
    out.extend(term.to_be_bytes());
    out
}

/// Decodes a v1 tombstone.
///
/// # Errors
/// [`MvccError::Corruption`] for anything but a well-formed v1 value (never panics).
pub fn decode(bytes: &[u8]) -> Result<Tombstone, ReplicaError> {
    let [version, kind, term @ ..] = bytes else {
        return Err(corrupt());
    };
    let term: [u8; 8] = term.try_into().map_err(|_| corrupt())?;
    let term = u64::from_be_bytes(term);
    match (*version, *kind) {
        (TOMBSTONE_FORMAT_VERSION, KIND_MERGED) if term == 0 => Ok(Tombstone::Merged),
        (TOMBSTONE_FORMAT_VERSION, KIND_REMOVED) => Ok(Tombstone::Removed { term }),
        _ => Err(corrupt()),
    }
}

/// Adds the put of `range_id`'s tombstone to `batch`.
pub fn put(batch: &mut WriteBatch, range_id: u64, tombstone: Tombstone) {
    batch.put(&tombstone_key(range_id), encode(tombstone));
}

/// The tombstone of `range_id` as the engine holds it.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value.
pub fn read(engine: &LsmEngine, range_id: u64) -> Result<Option<Tombstone>, ReplicaError> {
    engine
        .get(&tombstone_key(range_id), None)
        .map_err(MvccError::from)?
        .map(|bytes| decode(&bytes))
        .transpose()
}

/// Every tombstone the engine holds, in range id order.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value or key.
pub fn read_all(engine: &LsmEngine) -> Result<Vec<(u64, Tombstone)>, ReplicaError> {
    let storage = |e| ReplicaError::from(MvccError::from(e));
    // Meta slots keep the order and the prefixes of their logical keys (data-model.md §3.2):
    // the tombstones are the keys from the first one's slot that share its prefix.
    let first = tombstone_key(0);
    let prefix = &first[..first.len() - 8 - 1];
    let mut out = Vec::new();
    let mut it = crate::range_desc::prefix_iterator(engine, prefix)?;
    it.seek(&first).map_err(storage)?;
    while it.valid() && it.key().starts_with(prefix) {
        let key = it.key().to_vec();
        let range_id = key
            .get(prefix.len()..prefix.len() + 8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_be_bytes)
            .filter(|id| key == tombstone_key(*id))
            .ok_or_else(corrupt)?;
        out.push((range_id, decode(&it.value())?));
        it.next().map_err(storage)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::{path::Path, sync::Arc};

    use rustegon_sim::SimFileSystem;
    use rustegon_storage::EngineOptions;

    use super::*;
    use crate::range_desc::RangeDescriptor;

    #[test]
    fn pd_741_tombstone_v1_round_trips_and_refuses_damage() {
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] =
            include_bytes!("../tests/fixtures/formats/replica_tombstone/1/tombstone.bin");
        let removed = Tombstone::Removed { term: 0x0102_0304 };
        assert_eq!(encode(removed), fixture);
        assert_eq!(fixture.len(), TOMBSTONE_ENCODED_LEN);
        assert_eq!(decode(fixture).unwrap(), removed);
        assert_eq!(
            decode(&encode(Tombstone::Merged)).unwrap(),
            Tombstone::Merged
        );
        for cut in 0..fixture.len() {
            assert!(decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(decode(&other).is_err(), "unknown version");
        let mut other = fixture.to_vec();
        other[1] = 3;
        assert!(decode(&other).is_err(), "unknown kind");
        let mut merged = encode(Tombstone::Merged);
        merged[9] = 1;
        assert!(decode(&merged).is_err(), "merged with a term");
    }

    /// The key lies in no range's spans, whatever the layout: no snapshot clears it and no
    /// destruction deletes it (module docs, "Where").
    #[test]
    fn pd_741_tombstone_key_lies_outside_every_span() {
        let key = tombstone_key(42);
        let whole = RangeDescriptor::whole(1).spans().unwrap();
        let split = RangeDescriptor::bounded(2, vec![0x03, 0, 0, 0, 0, 1], Vec::new())
            .spans()
            .unwrap();
        for (start, end) in whole.iter().chain(split.iter()) {
            let inside = key.as_slice() >= start.as_slice()
                && (end.is_empty() || key.as_slice() < end.as_slice());
            assert!(!inside, "{key:02x?} in [{start:02x?}, {end:02x?})");
        }
        let destroy = crate::range_split::destroy_batch(42);
        assert!(destroy.ops().iter().all(|op| match op {
            rustegon_storage::BatchOp::DeleteRange(s, e) => !(key >= *s && key < *e),
            _ => true,
        }));
    }

    #[test]
    fn pd_741_tombstones_are_read_back_in_range_order() {
        let fs = Arc::new(SimFileSystem::new());
        let engine = LsmEngine::open(fs, Path::new("/lsm"), EngineOptions::default()).unwrap();
        let mut batch = WriteBatch::new();
        put(&mut batch, 9, Tombstone::Merged);
        put(&mut batch, 3, Tombstone::Removed { term: 7 });
        // A neighbour of the area: range 1's descriptor is not a tombstone.
        batch.put(&crate::range_desc::descriptor_key(1), vec![1]);
        engine.write(&batch).unwrap();
        assert_eq!(
            read_all(&engine).unwrap(),
            vec![(3, Tombstone::Removed { term: 7 }), (9, Tombstone::Merged)]
        );
        assert_eq!(read(&engine, 9).unwrap(), Some(Tombstone::Merged));
        assert_eq!(read(&engine, 4).unwrap(), None);
    }
}
