// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Closed timestamps (replication.md §5 "Closed timestamps as implemented"; TC-REP-006,
//! FR-REP-001, FR-CDC-004, PD-370).
//!
//! A closed timestamp `ct` of a range is the leaseholder's promise that no write at or below
//! `ct` is ever applied after the entry that publishes it: a replica that applied that entry
//! holds every write at or below `ct`, for good. The leaseholder computes it per range with
//! `RangeEvaluator::closed_bound` (bounded by the range's own intents, PD-578 (a)) and
//! publishes it as an ordinary command whose batch is
//! the single put of the closed-timestamp value ([`command`]), so it is replicated, applied in
//! log order with the writes and persisted in one engine batch with the applied state, exactly
//! as a lease is ([`crate::lease`]). The rules that make it safe across lease changes are in
//! [`crate::raft_replica::RaftStore::start_closed`].
//!
//! **Closed-timestamp value v1** (persisted and replicated: changes only per
//! implementation-rules.md §6; fixture `tests/fixtures/formats/closed_ts/1/closed.bin`), big
//! endian, 13 bytes: `version u8 (= 1) ‖ closed (wall u64 ‖ logical u32)`, at the meta slot of the
//! range-id-local key `0x01 'r' range_id 'c'`. Decoders refuse every other shape and never
//! panic.

use rustegon_mvcc::{
    MvccError, ReplicaCommand, ReplicaError, Timestamp,
    key::{LOCAL_PREFIX, MvccKey},
    meta_key,
    replica::LOCAL_RANGE_ID_MARKER,
};
use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};

/// Format version of a persisted closed timestamp.
pub const CLOSED_TS_FORMAT_VERSION: u8 = 1;
/// Range-id-local tag of the closed timestamp (data-model.md §3.2).
pub const CLOSED_TS_TAG: u8 = b'c';
/// Encoded size of a closed-timestamp value v1.
pub const CLOSED_TS_ENCODED_LEN: usize = 1 + Timestamp::ENCODED_LEN;

fn corrupt() -> ReplicaError {
    MvccError::Corruption("closed timestamp".into()).into()
}

/// The engine key of a range's closed timestamp: the meta slot of `0x01 'r' range_id 'c'`.
#[must_use]
pub fn closed_ts_key(range_id: u64) -> Vec<u8> {
    let mut key = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    key.extend(range_id.to_be_bytes());
    key.push(CLOSED_TS_TAG);
    meta_key(&key)
}

/// Encodes a closed timestamp (module docs).
#[must_use]
pub fn encode(closed: Timestamp) -> Vec<u8> {
    let mut out = Vec::with_capacity(CLOSED_TS_ENCODED_LEN);
    out.push(CLOSED_TS_FORMAT_VERSION);
    out.extend(closed.to_be_bytes());
    out
}

/// Decodes a v1 closed timestamp.
///
/// # Errors
/// [`MvccError::Corruption`] for anything but a well-formed v1 value (never panics).
pub fn decode(bytes: &[u8]) -> Result<Timestamp, ReplicaError> {
    let (&version, rest) = bytes.split_first().ok_or_else(corrupt)?;
    let ts: [u8; Timestamp::ENCODED_LEN] = rest.try_into().map_err(|_| corrupt())?;
    if version != CLOSED_TS_FORMAT_VERSION {
        return Err(corrupt());
    }
    Ok(Timestamp::from_be_bytes(ts))
}

/// The command that publishes `closed` for `range_id`, proposed at `ts`.
#[must_use]
pub fn command(range_id: u64, closed: Timestamp, ts: Timestamp) -> ReplicaCommand {
    let mut batch = WriteBatch::new();
    batch.put(&closed_ts_key(range_id), encode(closed));
    ReplicaCommand::new(ts, batch)
}

/// The closed timestamp `payload` (an encoded command of `range_id`) publishes, if it is a
/// closed-timestamp command. Called for every applied command: it has one fixed length, so
/// anything else is told apart without decoding it.
#[must_use]
pub fn in_command(range_id: u64, payload: &[u8]) -> Option<Timestamp> {
    // Command format v1 (replication.md §2): version, ts, op count, then the one put as tag ‖
    // key ‖ value, key and value each behind a u32 length.
    const HEADER: usize = 1 + Timestamp::ENCODED_LEN + 4;
    let key = closed_ts_key(range_id);
    if payload.len() != HEADER + 1 + 4 + key.len() + 4 + CLOSED_TS_ENCODED_LEN {
        return None;
    }
    let command = ReplicaCommand::decode(payload).ok()?;
    match command.batch.ops() {
        [BatchOp::Put(k, value)] if *k == key => decode(value).ok(),
        _ => None,
    }
}

/// How many committed versions `payload` (an encoded command) writes at or below `closed`:
/// what a closed timestamp promises never happens once it is applied (TC-REP-006). Intents are
/// not counted (a transaction holding one at or below a closed timestamp bounds it, and its
/// commit writes the versions); deletions are not writes a reader at `closed` could miss (MVCC
/// GC removes only history below its threshold). An undecodable payload counts nothing: its
/// apply fails and poisons the replica anyway.
#[must_use]
pub fn writes_at_or_below(payload: &[u8], closed: Timestamp) -> u64 {
    let Ok(command) = ReplicaCommand::decode(payload) else {
        return 0;
    };
    let mut count = 0;
    for op in command.batch.ops() {
        if let BatchOp::Put(key, _) | BatchOp::Merge(key, _) = op
            && let Ok(MvccKey::Version(_, ts)) = MvccKey::decode(key)
            && ts <= closed
        {
            count += 1;
        }
    }
    count
}

/// The closed timestamp of `range_id` as the engine holds it; `None` when none was published.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value.
pub fn read_closed(engine: &LsmEngine, range_id: u64) -> Result<Option<Timestamp>, ReplicaError> {
    engine
        .get(&closed_ts_key(range_id), None)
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
    fn tc_rep_006_closed_ts_v1_round_trips_and_refuses_damage() {
        let closed = Timestamp::new(1_000_000_000, 3);
        // Persisted and replicated: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/closed_ts/1/closed.bin");
        assert_eq!(encode(closed), fixture);
        assert_eq!(fixture.len(), CLOSED_TS_ENCODED_LEN);
        assert_eq!(decode(fixture).unwrap(), closed);
        for cut in 0..fixture.len() {
            assert!(decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(decode(&other).is_err(), "unknown version");
    }

    #[test]
    fn tc_rep_006_closed_ts_command_is_recognised_and_nothing_else_is() {
        let closed = Timestamp::new(9, 1);
        let payload = command(7, closed, Timestamp::new(10, 0)).encode().unwrap();
        assert_eq!(in_command(7, &payload), Some(closed));
        assert_eq!(in_command(8, &payload), None);
        // A lease command of the same range is not one.
        let lease = crate::lease::Lease {
            holder: 1,
            sequence: 1,
            start: closed,
            term: crate::lease::LeaseTerm::Expiration(Timestamp::new(20, 0)),
        };
        let other = lease.command(7, closed).encode().unwrap();
        assert_eq!(in_command(7, &other), None);
        assert_eq!(in_command(7, &[]), None);
        assert_eq!(writes_at_or_below(&payload, Timestamp::MAX), 0, "meta key");
    }

    #[test]
    fn tc_rep_006_versions_at_or_below_a_closed_timestamp_are_counted() {
        let mut batch = WriteBatch::new();
        batch.put(&version_key(b"\x03a", Timestamp::new(5, 0)), vec![1]);
        batch.merge(&version_key(b"\x03b", Timestamp::new(6, 0)), vec![1]);
        batch.put(&version_key(b"\x03c", Timestamp::new(7, 0)), vec![1]);
        batch.put(&meta_key(b"\x03d"), vec![1]);
        batch.delete(&version_key(b"\x03e", Timestamp::new(1, 0)));
        let payload = ReplicaCommand::new(Timestamp::new(8, 0), batch)
            .encode()
            .unwrap();
        assert_eq!(writes_at_or_below(&payload, Timestamp::new(4, 9)), 0);
        assert_eq!(writes_at_or_below(&payload, Timestamp::new(6, 0)), 2);
        assert_eq!(writes_at_or_below(&payload, Timestamp::new(7, 0)), 3);
    }
}
