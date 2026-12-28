// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Splits and merges of ranges as replicated commands (distributed-architecture.md §4;
//! replication.md §2 "Splits and merges"; FR-SHD-001, AC-SHD-002; PD-540…PD-546).
//!
//! A split or a merge is one command in the log of the **left** range, proposed by its
//! leaseholder (a merge is preceded by a *freeze* command in the log of the right range).
//! Every replica applies it in **one** engine batch together with the left range's applied
//! state, so a crash keeps all of it or none, and the log replays it otherwise. The batch is
//! built by the proposer from its applied state; the apply only writes it and then changes
//! the store's in-memory ranges ([`crate::raft_replica::RaftStore`]).
//!
//! **Split** of `L = [s, e)` at `k` into `L' = [s, k)` and a new range `R = [k, e)`: `L'` and
//! `R` at generation `L.generation + 1`, `R` with `L`'s replicas (same replica ids); both
//! descriptors (`range_desc::put_descriptor`; their meta1 entries are written afterwards
//! through range 1's log, `crate::meta1`, PD-540 (d)), and the whole initial state of `R`: its
//! applied state at
//! ([`RIGHT_INITIAL_INDEX`], [`RIGHT_INITIAL_TERM`]) with the command's timestamp, its
//! configuration (`L`'s), its lease (`L`'s: the same holder keeps serving the keys) and its
//! closed timestamp (`L`'s promise covered `R`'s keys). `R`'s log starts after that position,
//! so a replica that holds nothing of `R` can only be given it by a snapshot, never by
//! replaying entries over data it does not have (as raft-rs' log of a new group would). A
//! *split-off record* in `L`'s range-id-local keys (`0x01 'r' L 'x' ‖ R` → `R`'s descriptor)
//! tells a replica that learns the split from a snapshot of `L` which ranges to create.
//!
//! **Merge** of `L` with its right neighbour `R` (same replicas): `R` is frozen first (a
//! [`Trigger::Freeze`] in `R`'s log: from its application on, `R` takes no command but lease
//! renewals and serves no read), then `L`'s command widens `L` to `[s, R.end)` at generation
//! `max(L, R) + 1` (the meta1 update follows, `crate::meta1`), raises `L`'s closed timestamp
//! to `R`'s and records [`Trigger::Merge`] with `R`'s freeze index. `R`'s data is already in the engine under the
//! same keys; each replica then destroys its replica of `R` (its group, its log, its
//! range-id-local keys), once its `R` applied the freeze index, otherwise it has the merged
//! range repaired by a snapshot ([`NEEDS_SNAPSHOT_TAG`]).
//!
//! **Persisted formats** (implementation-rules.md §6; fixtures
//! `tests/fixtures/formats/range_trigger/1/`), big endian, in range-id-local keys:
//! - *trigger record* `0x01 'r' range_id 'T'` (meta slot): the last split, freeze or merge the
//!   range applied, `version u8 (= 1) ‖ kind u8 ‖ fields`: kind 1 split `right u64 ‖
//!   left_generation u64`, 2 freeze `left u64`, 3 merge `right u64 ‖ freeze_index u64 ‖
//!   right_generation u64 ‖ left_generation u64`. Always the **first** op of its command, so an
//!   apply recognises a trigger without decoding others. `left_generation` is the generation
//!   the proposer saw: a replica applies the trigger only on that generation, otherwise the
//!   entry applies as an empty one (a second trigger proposed before the first applied is
//!   void on every replica alike).
//! - *split-off record* `0x01 'r' L 'x' ‖ R (u64)`: descriptor v2 of `R` as split off.
//! - *needs-snapshot marker* `0x01 'r' range_id 'n'`: `version u8 (= 1)`; the range opens
//!   poisoned and asks for a snapshot, whose install removes the marker with the range's keys.

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    MvccError, RangeAppliedState, ReplicaCommand, ReplicaError, Timestamp,
    key::LOCAL_PREFIX,
    meta_key,
    replica::{COMMAND_FORMAT_VERSION, LOCAL_RANGE_ID_MARKER},
};
use rustegon_raft::group::Membership;
use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};

use crate::{
    closed_ts::{self, closed_ts_key},
    lease::{Lease, lease_key},
    raft_apply::membership_key,
    range_desc::{RangeDescriptor, descriptor_key, put_descriptor},
};

/// Format version of the trigger record and of the needs-snapshot marker.
pub const TRIGGER_FORMAT_VERSION: u8 = 1;
/// Range-id-local tag of the trigger record.
pub const TRIGGER_TAG: u8 = b'T';
/// Range-id-local tag of the split-off records.
pub const SPLIT_OFF_TAG: u8 = b'x';
/// Range-id-local tag of the needs-snapshot marker.
pub const NEEDS_SNAPSHOT_TAG: u8 = b'n';
/// Applied index a range created by a split starts at (its log continues after it).
pub const RIGHT_INITIAL_INDEX: u64 = 10;
/// Term of [`RIGHT_INITIAL_INDEX`].
pub const RIGHT_INITIAL_TERM: u64 = 5;

const KIND_SPLIT: u8 = 1;
const KIND_FREEZE: u8 = 2;
const KIND_MERGE: u8 = 3;

/// A split, freeze or merge, as recorded in its command (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    /// The range split off `right` at its new end.
    Split {
        /// Id of the new range.
        right: u64,
        /// Generation of the range when the split was proposed.
        left_generation: u64,
    },
    /// The range is frozen until `left` subsumes it.
    Freeze {
        /// The range it merges into.
        left: u64,
    },
    /// The range subsumed its right neighbour.
    Merge {
        /// The subsumed range.
        right: u64,
        /// Log index of `right`'s freeze: every write of `right` is at or below it.
        freeze_index: u64,
        /// Generation of `right`'s descriptor when it was subsumed.
        right_generation: u64,
        /// Generation of the range when the merge was proposed.
        left_generation: u64,
    },
}

pub(crate) fn id_local(range_id: u64, tag: u8) -> Vec<u8> {
    let mut key = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    key.extend(range_id.to_be_bytes());
    key.push(tag);
    key
}

/// The engine key of `range_id`'s trigger record.
#[must_use]
pub fn trigger_key(range_id: u64) -> Vec<u8> {
    meta_key(&id_local(range_id, TRIGGER_TAG))
}

/// The engine key of the split-off record of `right` in `left`.
#[must_use]
pub fn split_off_key(left: u64, right: u64) -> Vec<u8> {
    let mut key = id_local(left, SPLIT_OFF_TAG);
    key.extend(right.to_be_bytes());
    meta_key(&key)
}

/// The engine key of `range_id`'s needs-snapshot marker.
#[must_use]
pub fn needs_snapshot_key(range_id: u64) -> Vec<u8> {
    meta_key(&id_local(range_id, NEEDS_SNAPSHOT_TAG))
}

fn corrupt(what: impl Into<String>) -> ReplicaError {
    MvccError::Corruption(what.into()).into()
}

impl Trigger {
    /// Encodes the trigger record (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![TRIGGER_FORMAT_VERSION];
        match *self {
            Self::Split {
                right,
                left_generation,
            } => {
                out.push(KIND_SPLIT);
                out.extend(right.to_be_bytes());
                out.extend(left_generation.to_be_bytes());
            }
            Self::Freeze { left } => {
                out.push(KIND_FREEZE);
                out.extend(left.to_be_bytes());
            }
            Self::Merge {
                right,
                freeze_index,
                right_generation,
                left_generation,
            } => {
                out.push(KIND_MERGE);
                for n in [right, freeze_index, right_generation, left_generation] {
                    out.extend(n.to_be_bytes());
                }
            }
        }
        out
    }

    /// Decodes a trigger record.
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for another version or kind, truncation or trailing bytes
    /// (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, ReplicaError> {
        let bad = || corrupt("range trigger record");
        let [TRIGGER_FORMAT_VERSION, kind, rest @ ..] = bytes else {
            return Err(bad());
        };
        let numbers: Vec<u64> = rest
            .chunks(8)
            .map(|c| <[u8; 8]>::try_from(c).map(u64::from_be_bytes))
            .collect::<Result<_, _>>()
            .map_err(|_| bad())?;
        match (*kind, numbers.as_slice()) {
            (KIND_SPLIT, &[right, left_generation]) => Ok(Self::Split {
                right,
                left_generation,
            }),
            (KIND_FREEZE, &[left]) => Ok(Self::Freeze { left }),
            (KIND_MERGE, &[right, freeze_index, right_generation, left_generation]) => {
                Ok(Self::Merge {
                    right,
                    freeze_index,
                    right_generation,
                    left_generation,
                })
            }
            _ => Err(bad()),
        }
    }

    /// The trigger `payload` (an encoded command of `range_id`) records, if it is a trigger
    /// command: its first op puts `range_id`'s trigger record. Called for every applied
    /// command, so anything else is told apart by a byte comparison, without decoding it.
    #[must_use]
    pub fn in_command(range_id: u64, payload: &[u8]) -> Option<Self> {
        let (_, value) = first_put(payload, &trigger_key(range_id))?;
        Self::decode(&value).ok()
    }
}

/// The command `payload` and the value of its first op when that op puts `key`; `None`
/// otherwise. Told apart by a byte comparison before anything is decoded: called for every
/// applied command.
pub(crate) fn first_put(payload: &[u8], key: &[u8]) -> Option<(ReplicaCommand, Vec<u8>)> {
    // Command format v1 (replication.md §2): version, ts, op count, then the first op as
    // tag ‖ key ‖ value, the key behind a u32 length.
    const FIRST_OP: usize = 1 + Timestamp::ENCODED_LEN + 4;
    const TAG_PUT: u8 = 1;
    let len = u32::try_from(key.len()).ok()?.to_be_bytes();
    if payload.first() != Some(&COMMAND_FORMAT_VERSION)
        || payload.get(FIRST_OP) != Some(&TAG_PUT)
        || payload.get(FIRST_OP + 1..FIRST_OP + 5) != Some(&len[..])
        || payload.get(FIRST_OP + 5..FIRST_OP + 5 + key.len()) != Some(key)
    {
        return None;
    }
    let command = ReplicaCommand::decode(payload).ok()?;
    let value = match command.batch.ops().first() {
        Some(BatchOp::Put(k, value)) if k.as_slice() == key => value.to_vec(),
        _ => return None,
    };
    Some((command, value))
}

/// The last trigger `range_id` applied, as the engine holds it.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable record.
pub fn read_trigger(engine: &LsmEngine, range_id: u64) -> Result<Option<Trigger>, ReplicaError> {
    engine
        .get(&trigger_key(range_id), None)
        .map_err(MvccError::from)?
        .map(|bytes| Trigger::decode(&bytes))
        .transpose()
}

/// Whether `range_id` carries the needs-snapshot marker.
///
/// # Errors
/// Storage errors.
pub fn needs_snapshot(engine: &LsmEngine, range_id: u64) -> Result<bool, ReplicaError> {
    Ok(engine
        .get(&needs_snapshot_key(range_id), None)
        .map_err(MvccError::from)?
        .is_some())
}

/// The split-off records of `left`: descriptors of the ranges it split off, by id.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable record.
pub fn read_split_offs(
    engine: &LsmEngine,
    left: u64,
) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let storage = |e| ReplicaError::from(MvccError::from(e));
    // Meta slots keep the order and the prefixes of their logical keys (data-model.md §3.2).
    let from = split_off_key(left, 0);
    let prefix = &from[..from.len() - 8 - 1];
    let mut out = Vec::new();
    let mut it = crate::range_desc::prefix_iterator(engine, prefix)?;
    it.seek(&from).map_err(storage)?;
    while it.valid() && it.key().starts_with(prefix) {
        let key = it.key().to_vec();
        let right = key
            .get(prefix.len()..prefix.len() + 8)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_be_bytes);
        if let Some(right) = right
            && key == split_off_key(left, right)
        {
            out.push(RangeDescriptor::decode(&it.value())?);
        }
        it.next().map_err(storage)?;
    }
    Ok(out)
}

/// `RGN-1001` for an argument of a split or merge.
pub(crate) fn invalid(message: impl Into<String>) -> ReplicaError {
    ReplicaError::Log(Error::new(ErrorCode::InvalidArgument, message).with_retryable(false))
}

/// `RGN-3003` naming `descriptor`'s generation: the request named keys `descriptor` does not
/// hold (any more); the caller refreshes its routing and retries (distributed-architecture.md
/// §3).
#[must_use]
pub fn mismatch(descriptor: &RangeDescriptor, what: &str) -> ReplicaError {
    ReplicaError::Log(
        Error::new(
            ErrorCode::RangeKeyMismatch,
            format!("range {}: {what}", descriptor.range_id),
        )
        .with_detail("range_id", descriptor.range_id.to_string())
        .with_detail("generation", descriptor.generation.to_string())
        .with_retryable(true),
    )
}

/// Checks that `key` may split `left` (PD-451, PD-540): strictly inside its bounds and a valid
/// split point of the keyspace (`rustegon_doc::keyspace::is_valid_split`).
///
/// # Errors
/// `RGN-1001` otherwise.
pub fn check_split_key(left: &RangeDescriptor, key: &[u8]) -> Result<(), ReplicaError> {
    if !rustegon_doc::keyspace::is_valid_split(key) {
        return Err(invalid(format!(
            "split key {key:02x?} is not a split point (a database or collection boundary, a \
             document key or a hash bucket start of the user namespace)"
        )));
    }
    if key <= left.start.as_slice() || (!left.end.is_empty() && key >= left.end.as_slice()) {
        return Err(invalid(format!(
            "split key {key:02x?} is not strictly inside range {}",
            left.range_id
        )));
    }
    Ok(())
}

/// What the proposer of a split knows of the left range (module docs).
#[derive(Debug, Clone)]
pub struct SplitInput<'a> {
    /// The left range's descriptor as applied.
    pub left: &'a RangeDescriptor,
    /// The split key.
    pub key: &'a [u8],
    /// Id of the new range.
    pub right_id: u64,
    /// The left range's configuration as applied.
    pub membership: &'a Membership,
    /// The left range's lease as applied.
    pub lease: Option<Lease>,
    /// The left range's closed timestamp as applied.
    pub closed: Option<Timestamp>,
    /// The command's timestamp (the proposer's HLC).
    pub ts: Timestamp,
}

/// The split command of `input` (module docs) and the two descriptors it writes, `(L', R)`.
///
/// # Errors
/// As [`check_split_key`]; `RGN-1001` for a right id of 0, `u64::MAX` or the left's.
pub fn split_command(
    input: &SplitInput<'_>,
) -> Result<(ReplicaCommand, RangeDescriptor, RangeDescriptor), ReplicaError> {
    let left = input.left;
    check_split_key(left, input.key)?;
    if matches!(input.right_id, 0 | u64::MAX) || input.right_id == left.range_id {
        return Err(invalid(format!("{} is not a new range id", input.right_id)));
    }
    let generation = left.generation.saturating_add(1);
    let new_left = RangeDescriptor {
        generation,
        end: input.key.to_vec(),
        ..left.clone()
    };
    let right = RangeDescriptor {
        range_id: input.right_id,
        generation,
        start: input.key.to_vec(),
        ..left.clone()
    };
    let mut batch = WriteBatch::new();
    // First op: what makes the apply recognise the command (`Trigger::in_command`).
    batch.put(
        &trigger_key(left.range_id),
        Trigger::Split {
            right: input.right_id,
            left_generation: left.generation,
        }
        .encode(),
    );
    put_descriptor(&mut batch, &new_left);
    put_descriptor(&mut batch, &right);
    batch.put(
        &split_off_key(left.range_id, right.range_id),
        right.encode(),
    );
    let state = RangeAppliedState {
        range_id: right.range_id,
        applied_index: RIGHT_INITIAL_INDEX,
        applied_term: RIGHT_INITIAL_TERM,
        max_ts: input.ts,
    };
    batch.put(
        &RangeAppliedState::engine_key(right.range_id),
        state.encode(),
    );
    batch.put(&membership_key(right.range_id), input.membership.encode());
    if let Some(lease) = input.lease {
        batch.put(&lease_key(right.range_id), lease.encode());
    }
    if let Some(closed) = input.closed {
        batch.put(&closed_ts_key(right.range_id), closed_ts::encode(closed));
    }
    Ok((ReplicaCommand::new(input.ts, batch), new_left, right))
}

/// The freeze command of `right` before it merges into `left` (module docs).
#[must_use]
pub fn freeze_command(right: u64, left: u64, ts: Timestamp) -> ReplicaCommand {
    let mut batch = WriteBatch::new();
    batch.put(&trigger_key(right), Trigger::Freeze { left }.encode());
    ReplicaCommand::new(ts, batch)
}

/// Checks that `right` may merge into `left`: adjacent, on the same nodes.
///
/// # Errors
/// `RGN-1001` otherwise.
pub fn check_merge(left: &RangeDescriptor, right: &RangeDescriptor) -> Result<(), ReplicaError> {
    if left.end.is_empty() || left.end != right.start || left.range_id == right.range_id {
        return Err(invalid(format!(
            "ranges {} and {} are not adjacent (left, then right)",
            left.range_id, right.range_id
        )));
    }
    let nodes = |d: &RangeDescriptor| {
        let mut n: Vec<(u64, u64)> = d
            .replicas
            .iter()
            .map(|r| (r.node_id, r.replica_id))
            .collect();
        n.sort_unstable();
        n
    };
    if nodes(left) != nodes(right) {
        return Err(invalid(format!(
            "ranges {} and {} do not have the same replicas",
            left.range_id, right.range_id
        )));
    }
    Ok(())
}

/// The merge command of `left` subsuming `right`, frozen at `freeze_index` (module docs), and
/// the merged descriptor. `closed` is the smaller of the two ranges' closed timestamps, `None`
/// when either has none (the merged range then has none: PD-582).
///
/// # Errors
/// As [`check_merge`].
pub fn merge_command(
    left: &RangeDescriptor,
    right: &RangeDescriptor,
    freeze_index: u64,
    closed: Option<Timestamp>,
    ts: Timestamp,
) -> Result<(ReplicaCommand, RangeDescriptor), ReplicaError> {
    check_merge(left, right)?;
    let merged = RangeDescriptor {
        generation: left.generation.max(right.generation).saturating_add(1),
        end: right.end.clone(),
        next_replica_id: left.next_replica_id.max(right.next_replica_id),
        ..left.clone()
    };
    let mut batch = WriteBatch::new();
    batch.put(
        &trigger_key(left.range_id),
        Trigger::Merge {
            right: right.range_id,
            freeze_index,
            right_generation: right.generation,
            left_generation: left.generation,
        }
        .encode(),
    );
    // The meta1 entries move with an update through range 1 (`meta1`, PD-540 (d)).
    put_descriptor(&mut batch, &merged);
    batch.delete(&split_off_key(left.range_id, right.range_id));
    match closed {
        Some(closed) => batch.put(&closed_ts_key(left.range_id), closed_ts::encode(closed)),
        None => batch.delete(&closed_ts_key(left.range_id)),
    };
    Ok((ReplicaCommand::new(ts, batch), merged))
}

/// The local write that destroys a replica's own keys (range-id-local span) after its range
/// was subsumed or found stale; the data and record spans belong to the range that took them.
#[must_use]
pub fn destroy_batch(range_id: u64) -> WriteBatch {
    let mut batch = WriteBatch::new();
    let start = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER]
        .into_iter()
        .chain(range_id.to_be_bytes())
        .collect::<Vec<u8>>();
    let end = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER]
        .into_iter()
        .chain(range_id.saturating_add(1).to_be_bytes())
        .collect::<Vec<u8>>();
    batch.delete_range(&start, &end);
    batch
}

/// Adds the needs-snapshot marker of `range_id` to `batch` (module docs).
pub fn mark_needs_snapshot(batch: &mut WriteBatch, range_id: u64) {
    batch.put(&needs_snapshot_key(range_id), vec![TRIGGER_FORMAT_VERSION]);
}

/// Whether `descriptor_key(range_id)` is put by a command: kept for the open's checks.
#[must_use]
pub fn writes_descriptor(cmd: &ReplicaCommand, range_id: u64) -> bool {
    let key = descriptor_key(range_id);
    cmd.batch
        .ops()
        .iter()
        .any(|op| matches!(op, BatchOp::Put(k, _) if *k == key))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::range_desc::{ReplicaDescriptor, ReplicaType};

    fn desc(id: u64, start: &[u8], end: &[u8]) -> RangeDescriptor {
        let mut d = RangeDescriptor::bounded(id, start.to_vec(), end.to_vec());
        d.replicas = (1..=3)
            .map(|n| ReplicaDescriptor {
                replica_id: n,
                node_id: n,
                store_id: 1,
                replica_type: ReplicaType::Voter,
            })
            .collect();
        d.next_replica_id = 4;
        d
    }

    /// Persisted: the fixtures never change (implementation-rules.md §6).
    #[test]
    fn fr_shd_001_trigger_record_v1_round_trips_and_refuses_damage() {
        let cases = [
            (
                Trigger::Split {
                    right: 9,
                    left_generation: 1,
                },
                &include_bytes!("../tests/fixtures/formats/range_trigger/1/split.bin")[..],
            ),
            (
                Trigger::Freeze { left: 3 },
                &include_bytes!("../tests/fixtures/formats/range_trigger/1/freeze.bin")[..],
            ),
            (
                Trigger::Merge {
                    right: 9,
                    freeze_index: 42,
                    right_generation: 2,
                    left_generation: 4,
                },
                &include_bytes!("../tests/fixtures/formats/range_trigger/1/merge.bin")[..],
            ),
        ];
        for (trigger, fixture) in cases {
            assert_eq!(trigger.encode(), fixture, "{trigger:?}");
            assert_eq!(Trigger::decode(fixture).unwrap(), trigger);
            for cut in 0..fixture.len() {
                assert!(Trigger::decode(&fixture[..cut]).is_err(), "cut {cut}");
            }
            assert!(Trigger::decode(&[fixture, &[0][..]].concat()).is_err());
            let mut other = fixture.to_vec();
            other[0] = 2;
            assert!(Trigger::decode(&other).is_err(), "unknown version");
            other[0] = 1;
            other[1] = 7;
            assert!(Trigger::decode(&other).is_err(), "unknown kind");
        }
    }

    #[test]
    fn fr_shd_001_split_command_is_recognised_and_cuts_the_range() {
        let db = |n: u8| vec![0x03, 0, 0, 0, 0, n];
        let left = desc(3, &db(1), &db(5));
        let membership = Membership::voters(vec![1, 2, 3]);
        let ts = Timestamp::new(100, 1);
        let input = SplitInput {
            left: &left,
            key: &db(3),
            right_id: 9,
            membership: &membership,
            lease: None,
            closed: Some(Timestamp::new(90, 0)),
            ts,
        };
        let (cmd, l, r) = split_command(&input).unwrap();
        assert_eq!(
            (l.start.as_slice(), l.end.as_slice()),
            (&db(1)[..], &db(3)[..])
        );
        assert_eq!(
            (r.start.as_slice(), r.end.as_slice()),
            (&db(3)[..], &db(5)[..])
        );
        assert_eq!((l.generation, r.generation), (2, 2));
        assert_eq!(r.replicas, left.replicas);
        let payload = cmd.encode().unwrap();
        assert_eq!(
            Trigger::in_command(3, &payload),
            Some(Trigger::Split {
                right: 9,
                left_generation: 1
            })
        );
        assert_eq!(Trigger::in_command(9, &payload), None);
        assert!(writes_descriptor(&cmd, 3) && writes_descriptor(&cmd, 9));
        // Refusals: at or outside the bounds, not a split point, a used id.
        for key in [db(1), db(5), db(7), vec![0x03, 0, 0, 0]] {
            let bad = SplitInput {
                key: &key,
                ..input.clone()
            };
            let e = split_command(&bad).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{key:02x?}");
        }
        for right_id in [0, 3, u64::MAX] {
            let bad = SplitInput {
                right_id,
                ..input.clone()
            };
            assert!(split_command(&bad).is_err(), "{right_id}");
        }
        // A plain command is no trigger.
        let mut batch = WriteBatch::new();
        batch.put(b"x", b"y".to_vec());
        let plain = ReplicaCommand::new(ts, batch).encode().unwrap();
        assert_eq!(Trigger::in_command(3, &plain), None);
    }

    #[test]
    fn fr_shd_002_merge_command_widens_the_left_range() {
        let db = |n: u8| vec![0x03, 0, 0, 0, 0, n];
        let mut left = desc(3, &db(1), &db(3));
        left.generation = 4;
        let right = desc(9, &db(3), &[]);
        let (cmd, merged) = merge_command(&left, &right, 17, None, Timestamp::new(5, 0)).unwrap();
        assert_eq!(
            (merged.start.as_slice(), merged.end.as_slice()),
            (&db(1)[..], &[][..])
        );
        assert_eq!(merged.generation, 5);
        assert_eq!(
            Trigger::in_command(3, &cmd.encode().unwrap()),
            Some(Trigger::Merge {
                right: 9,
                freeze_index: 17,
                right_generation: 1,
                left_generation: 4
            })
        );
        // PD-582: the merged range keeps the closed timestamp it is given (the smaller of the
        // two), and none when it is given none.
        let closed_key = closed_ts_key(3);
        assert!(
            cmd.batch
                .ops()
                .contains(&BatchOp::Delete(closed_key.clone()))
        );
        let ct = Timestamp::new(4, 0);
        let (with, _) = merge_command(&left, &right, 17, Some(ct), Timestamp::new(5, 0)).unwrap();
        assert!(
            with.batch
                .ops()
                .contains(&BatchOp::Put(closed_key, closed_ts::encode(ct).into()))
        );
        // Not adjacent, other replicas.
        assert!(merge_command(&right, &left, 1, None, Timestamp::new(5, 0)).is_err());
        let mut elsewhere = right.clone();
        elsewhere.replicas.pop();
        assert!(check_merge(&left, &elsewhere).is_err());
        let freeze = freeze_command(9, 3, Timestamp::new(5, 0));
        assert_eq!(
            Trigger::in_command(9, &freeze.encode().unwrap()),
            Some(Trigger::Freeze { left: 3 })
        );
    }
}
