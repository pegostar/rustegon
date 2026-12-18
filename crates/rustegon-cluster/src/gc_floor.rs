// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replicated per-range GC floors (ADR-048 point 1; PD-754; storage-engine.md §11).
//!
//! The GC threshold of a store (`GcThreshold`) lives in memory on one node. Without a
//! replicated record a new leaseholder, or a node after a restart, would serve reads below what
//! an earlier leaseholder's GC deleted, and return a history with versions missing. So the
//! leaseholder's GC writes the threshold it used, the range's *GC floor*, as the **last put of
//! every GC command** ([`append`]): the floor applies atomically with the deletions it allows.
//! Before writing such a command's engine batch a replica raises its in-memory floor
//! ([`in_command`]); readers check the floor after pinning their engine view, so a read either
//! pinned a view from before the deletions or sees the raised floor. Floors only rise.
//!
//! **GC floor value v1** (persisted and replicated: changes only per implementation-rules.md
//! §6; fixture `tests/fixtures/formats/gc_floor/1/floor.bin`), big endian, 13 bytes:
//! `version u8 (= 1) ‖ floor (wall u64 ‖ logical u32)`, at the meta slot of the
//! range-id-local key `0x01 'r' range_id 'f'` (inside the range's span: snapshots carry it).
//! Decoders refuse every other shape and never panic.

use rustegon_mvcc::{
    MvccError, ReplicaCommand, ReplicaError, Timestamp, key::LOCAL_PREFIX, meta_key,
    replica::LOCAL_RANGE_ID_MARKER,
};
use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};

/// Format version of a persisted GC floor.
pub const GC_FLOOR_FORMAT_VERSION: u8 = 1;
/// Range-id-local tag of the GC floor (data-model.md §3.2).
pub const GC_FLOOR_TAG: u8 = b'f';
/// Encoded size of a GC floor value v1.
pub const GC_FLOOR_ENCODED_LEN: usize = 1 + Timestamp::ENCODED_LEN;

fn corrupt() -> ReplicaError {
    MvccError::Corruption("GC floor".into()).into()
}

/// The engine key of a range's GC floor: the meta slot of `0x01 'r' range_id 'f'`.
#[must_use]
pub fn gc_floor_key(range_id: u64) -> Vec<u8> {
    let mut key = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    key.extend(range_id.to_be_bytes());
    key.push(GC_FLOOR_TAG);
    meta_key(&key)
}

/// Encodes a GC floor (module docs).
#[must_use]
pub fn encode(floor: Timestamp) -> Vec<u8> {
    let mut out = Vec::with_capacity(GC_FLOOR_ENCODED_LEN);
    out.push(GC_FLOOR_FORMAT_VERSION);
    out.extend(floor.to_be_bytes());
    out
}

/// Decodes a v1 GC floor.
///
/// # Errors
/// [`MvccError::Corruption`] for anything but a well-formed v1 value (never panics).
pub fn decode(bytes: &[u8]) -> Result<Timestamp, ReplicaError> {
    let (&version, rest) = bytes.split_first().ok_or_else(corrupt)?;
    let ts: [u8; Timestamp::ENCODED_LEN] = rest.try_into().map_err(|_| corrupt())?;
    if version != GC_FLOOR_FORMAT_VERSION {
        return Err(corrupt());
    }
    Ok(Timestamp::from_be_bytes(ts))
}

/// Ends the GC batch of `range_id` with the put of its floor (module docs: it must be the last
/// op, which is how [`in_command`] finds it without decoding other commands).
pub fn append(batch: &mut WriteBatch, range_id: u64, floor: Timestamp) {
    batch.put(&gc_floor_key(range_id), encode(floor));
}

/// The GC floor `payload` (an encoded command of `range_id`) sets, if its last op is the put of
/// that range's floor. Called for every applied command: a command whose bytes do not end with
/// the floor key and a 13-byte value is told apart without decoding it.
#[must_use]
pub fn in_command(range_id: u64, payload: &[u8]) -> Option<Timestamp> {
    // Command format v1 (replication.md §2): a put is tag ‖ key ‖ value, each of key and value
    // behind a u32 BE length, so the last op of a command without ingests ends the payload.
    let key = gc_floor_key(range_id);
    let tail = 4 + key.len() + 4 + GC_FLOOR_ENCODED_LEN;
    let start = payload.len().checked_sub(tail)?;
    let (key_len, rest) = payload[start..].split_at(4);
    if key_len != u32::try_from(key.len()).ok()?.to_be_bytes() || !rest.starts_with(&key) {
        return None;
    }
    let command = ReplicaCommand::decode(payload).ok()?;
    if !command.ingests.is_empty() {
        return None;
    }
    match command.batch.ops().last() {
        Some(BatchOp::Put(k, value)) if *k == key => decode(value).ok(),
        _ => None,
    }
}

/// The GC floor of `range_id` as the engine holds it; `None` when no GC ran on it.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value.
pub fn read_floor(engine: &LsmEngine, range_id: u64) -> Result<Option<Timestamp>, ReplicaError> {
    engine
        .get(&gc_floor_key(range_id), None)
        .map_err(MvccError::from)?
        .map(|bytes| decode(&bytes))
        .transpose()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use rustegon_mvcc::version_key;

    use super::*;

    #[test]
    fn adr_048_gc_floor_v1_round_trips_and_refuses_damage() {
        let floor = Timestamp::new(1_000_000_000, 3);
        // Persisted and replicated: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/gc_floor/1/floor.bin");
        assert_eq!(encode(floor), fixture);
        assert_eq!(fixture.len(), GC_FLOOR_ENCODED_LEN);
        assert_eq!(decode(fixture).unwrap(), floor);
        for cut in 0..fixture.len() {
            assert!(decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(decode(&other).is_err(), "unknown version");
    }

    #[test]
    fn adr_048_gc_floor_is_found_as_the_last_put_only() {
        let floor = Timestamp::new(9, 1);
        let mut batch = WriteBatch::new();
        batch.delete(&version_key(b"\x03a", Timestamp::new(1, 0)));
        append(&mut batch, 7, floor);
        let payload = ReplicaCommand::new(Timestamp::new(10, 0), batch)
            .encode()
            .unwrap();
        assert_eq!(in_command(7, &payload), Some(floor));
        assert_eq!(in_command(8, &payload), None, "another range");

        // Not last: not a GC command's floor.
        let mut batch = WriteBatch::new();
        append(&mut batch, 7, floor);
        batch.delete(&version_key(b"\x03a", Timestamp::new(1, 0)));
        let payload = ReplicaCommand::new(Timestamp::new(10, 0), batch)
            .encode()
            .unwrap();
        assert_eq!(in_command(7, &payload), None);

        // A closed-timestamp command of the same range (same shape, other tag) is not one.
        let closed = crate::closed_ts::command(7, floor, Timestamp::new(10, 0))
            .encode()
            .unwrap();
        assert_eq!(in_command(7, &closed), None);
        assert_eq!(in_command(7, &[]), None);
    }
}
