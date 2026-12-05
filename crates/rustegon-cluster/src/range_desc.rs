// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range descriptors of the static pre-split (replication.md §2 "Static multi-range placement";
//! FR-REP-001, PD-293, PD-345…PD-347).
//!
//! The key space is cut once, at cluster init, by an ordered list of split keys into ranges
//! numbered `1..` in key order; nothing splits, merges or moves a range before M6. A range
//! `[start, end)` owns three disjoint spans of engine keys ([`RangeDescriptor::spans`]): the
//! transaction records anchored in it, its range-id-local keys, and its data. Every engine key
//! of the layout (data-model.md §3.2) is in exactly one range.
//!
//! **Descriptor v1** (persisted: changes only per implementation-rules.md §6; fixture
//! `tests/fixtures/formats/range_descriptor/1/descriptor.bin`), big endian: `version u8 (= 1) ‖
//! range_id u64 ‖ start ‖ end`, each key `len u32 ‖ bytes`; an empty `start` is the beginning of
//! the key space, an empty `end` its end. Stored at the meta slot of the range-id-local key
//! `0x01 'r' range_id 'd'`. Decoders refuse every other shape and never panic.

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    MvccError, ReplicaCommand, ReplicaError,
    key::{LOCAL_PREFIX, txn_record_prefix},
    meta_key,
    replica::LOCAL_RANGE_ID_MARKER,
};
use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};

/// Format version of a persisted descriptor.
pub const DESCRIPTOR_FORMAT_VERSION: u8 = 1;
/// Range-id-local tag of the descriptor (data-model.md §3.2).
pub const DESCRIPTOR_TAG: u8 = b'd';
/// Id of the first range of a pre-split (the only one without split keys).
pub const FIRST_RANGE_ID: u64 = 1;
/// First key past the layout of data-model.md §3.2 (first bytes `0x01` to `0x03`).
pub(crate) const KEYSPACE_END: [u8; 1] = [0x04];
/// Namespace byte of user data (data-model.md §3.2): split keys are user keys.
const NS_USER: u8 = 0x03;
/// Lengths of a split key: `0x03 ‖ tenant ‖ db_id` and `… ‖ coll_id` (data-model.md §3.2).
const SPLIT_KEY_LENGTHS: [usize; 2] = [6, 10];

/// A span `[start, end)` of engine keys.
pub type Span = (Vec<u8>, Vec<u8>);

/// One range of the pre-split (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeDescriptor {
    /// The range (= Raft group id).
    pub range_id: u64,
    /// First key of the range; empty for the beginning of the key space.
    pub start: Vec<u8>,
    /// First key past the range; empty for the end of the key space.
    pub end: Vec<u8>,
}

fn invalid(what: impl Into<String>) -> ReplicaError {
    MvccError::InvalidArgument(what.into()).into()
}

fn corrupt(what: impl Into<String>) -> ReplicaError {
    MvccError::Corruption(what.into()).into()
}

fn id_local(range_id: u64) -> Vec<u8> {
    let mut key = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    key.extend(range_id.to_be_bytes());
    key
}

/// The engine key of a range's descriptor: the meta slot of `0x01 'r' range_id 'd'`.
#[must_use]
pub fn descriptor_key(range_id: u64) -> Vec<u8> {
    let mut key = id_local(range_id);
    key.push(DESCRIPTOR_TAG);
    meta_key(&key)
}

impl RangeDescriptor {
    /// The single range of a store that is not split: the whole key space.
    #[must_use]
    pub fn whole(range_id: u64) -> Self {
        Self {
            range_id,
            start: Vec::new(),
            end: Vec::new(),
        }
    }

    /// Whether the range is the whole key space.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.start.is_empty() && self.end.is_empty()
    }

    /// Encodes the descriptor (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(17 + self.start.len() + self.end.len());
        out.push(DESCRIPTOR_FORMAT_VERSION);
        out.extend(self.range_id.to_be_bytes());
        for key in [&self.start, &self.end] {
            // A split key is at most 10 bytes.
            out.extend(u32::try_from(key.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend(key);
        }
        out
    }

    /// Decodes a v1 descriptor.
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for anything but a well-formed v1 descriptor (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, ReplicaError> {
        let bad = || corrupt("range descriptor");
        let (&version, rest) = bytes.split_first().ok_or_else(bad)?;
        if version != DESCRIPTOR_FORMAT_VERSION {
            return Err(bad());
        }
        let (range_id, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let take = |rest: &mut &[u8]| {
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let (key, tail) =
                tail.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
            *rest = tail;
            Some(key.to_vec())
        };
        let mut rest = rest;
        let start = take(&mut rest).ok_or_else(bad)?;
        let end = take(&mut rest).ok_or_else(bad)?;
        if !rest.is_empty() || (!end.is_empty() && start >= end) {
            return Err(bad());
        }
        Ok(Self {
            range_id: u64::from_be_bytes(*range_id),
            start,
            end,
        })
    }

    /// The spans of engine keys the range owns, disjoint and in key order (replication.md §2
    /// "Static multi-range placement", "Key spans"): the transaction records anchored in
    /// `[start, end)`, the range-id-local keys, the data. For the whole key space these are
    /// everything below the range-id-local area, the range's own keys there, and from
    /// `0x01 's'` to the end of the layout.
    ///
    /// # Errors
    /// [`MvccError::InvalidArgument`] for the range id `u64::MAX`.
    pub fn spans(&self) -> Result<[Span; 3], ReplicaError> {
        let next = self
            .range_id
            .checked_add(1)
            .ok_or_else(|| invalid(format!("range id {}", self.range_id)))?;
        let id_local_area = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
        let records = (
            if self.start.is_empty() {
                Vec::new()
            } else {
                txn_record_prefix(&self.start)
            },
            if self.end.is_empty() {
                id_local_area
            } else {
                txn_record_prefix(&self.end)
            },
        );
        let data = (
            if self.start.is_empty() {
                vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER + 1]
            } else {
                self.start.clone()
            },
            if self.end.is_empty() {
                KEYSPACE_END.to_vec()
            } else {
                self.end.clone()
            },
        );
        Ok([records, (id_local(self.range_id), id_local(next)), data])
    }

    /// Whether every key of `cmd` is one of the range's ([`RangeDescriptor::spans`]): a range
    /// delete or an ingest must lie within one span.
    #[must_use]
    pub fn holds(&self, cmd: &ReplicaCommand) -> bool {
        let Ok(spans) = self.spans() else {
            return false;
        };
        let within = |start: &[u8], end: Option<&[u8]>| {
            spans.iter().any(|(lo, hi)| {
                lo.as_slice() <= start
                    && start < hi.as_slice()
                    && end.is_none_or(|end| end <= hi.as_slice())
            })
        };
        cmd.batch.ops().iter().all(|op| match op {
            BatchOp::Put(key, _)
            | BatchOp::Delete(key)
            | BatchOp::SingleDelete(key)
            | BatchOp::Merge(key, _) => within(key, None),
            BatchOp::DeleteRange(start, end) => within(start, Some(end)),
        }) && cmd
            .ingests
            .iter()
            .all(|i| within(&i.span_start, Some(&i.span_end)))
    }
}

/// The ranges cut by `split_keys`, with ids from [`FIRST_RANGE_ID`] in key order (module docs);
/// no split key gives the one range holding the whole key space.
///
/// A split key is a database or collection boundary of the user namespace, `0x03 ‖ tenant ‖
/// db_id` or `… ‖ coll_id` (6 or 10 bytes): no logical key is shorter than that, so none is a
/// strict prefix of a split key and all engine keys of a logical key (meta slot, versions) are
/// on one side of it.
///
/// # Errors
/// [`MvccError::InvalidArgument`] for a split key of another shape, or keys not strictly
/// increasing.
pub fn pre_split(split_keys: &[Vec<u8>]) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    for key in split_keys {
        if key.first() != Some(&NS_USER) || !SPLIT_KEY_LENGTHS.contains(&key.len()) {
            return Err(invalid(format!(
                "split key {key:02x?}: not a database or collection boundary of the user \
                 namespace (0x03, tenant, db id and optionally collection id)"
            )));
        }
    }
    if !split_keys.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(invalid("split keys are not strictly increasing"));
    }
    let bounds: Vec<&[u8]> = std::iter::once(&[][..])
        .chain(split_keys.iter().map(Vec::as_slice))
        .chain(std::iter::once(&[][..]))
        .collect();
    Ok(bounds
        .windows(2)
        .zip(FIRST_RANGE_ID..)
        .map(|(pair, range_id)| RangeDescriptor {
            range_id,
            start: pair[0].to_vec(),
            end: pair[1].to_vec(),
        })
        .collect())
}

/// The range among `descriptors` that holds every key of `cmd` (routing on the node,
/// replication.md §2 "Static multi-range placement").
///
/// # Errors
/// `RGN-2009` (`reason = multi_range`, not retryable) for a command whose keys are in more
/// than one range: nothing was proposed, and a command is never cut into one proposal per
/// range, which would not be atomic (PD-345). `RGN-3003` for a key no range holds.
pub fn route(descriptors: &[RangeDescriptor], cmd: &ReplicaCommand) -> Result<u64, ReplicaError> {
    if let Some(range) = descriptors.iter().find(|d| d.holds(cmd)) {
        return Ok(range.range_id);
    }
    // Not in one range: in several, or holding a key outside all of them.
    let single = |op: &BatchOp| {
        let mut one = WriteBatch::new();
        match op.clone() {
            BatchOp::Put(key, value) => one.put(&key, value),
            BatchOp::Delete(key) => one.delete(&key),
            BatchOp::SingleDelete(key) => one.single_delete(&key),
            BatchOp::Merge(key, value) => one.merge(&key, value),
            // Its first key places it: a range delete that reaches past its range is a
            // command over several ranges.
            BatchOp::DeleteRange(start, _) => one.delete(&start),
        };
        ReplicaCommand::new(cmd.ts, one)
    };
    let placed = cmd
        .batch
        .ops()
        .iter()
        .all(|op| descriptors.iter().any(|d| d.holds(&single(op))));
    if placed && cmd.ingests.is_empty() {
        Err(ReplicaError::Log(
            Error::new(
                ErrorCode::PreconditionFailed,
                "the command writes keys of more than one range; transactions across ranges \
                 arrive with the distributed coordinator (M6)",
            )
            .with_detail("reason", "multi_range")
            .with_retryable(false),
        ))
    } else {
        Err(outside("no range of this store"))
    }
}

/// `RGN-3003`: a command with a key outside `what`.
pub(crate) fn outside(what: &str) -> ReplicaError {
    ReplicaError::Log(Error::new(
        ErrorCode::RangeKeyMismatch,
        format!("the command holds a key outside {what}"),
    ))
}

/// The descriptors persisted in `engine`, in range id order.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable descriptor or one stored under
/// another range's key.
pub fn read_descriptors(engine: &LsmEngine) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let storage = |e| ReplicaError::from(MvccError::from(e));
    let mut out = Vec::new();
    let mut it = engine.iterator(None).map_err(storage)?;
    let area = [LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    it.seek(&area).map_err(storage)?;
    while it.valid() && it.key().starts_with(&area) {
        let id = it.key().get(2..10).and_then(|id| id.try_into().ok());
        if let Some(range_id) = id.map(u64::from_be_bytes)
            && it.key() == descriptor_key(range_id)
        {
            let descriptor = RangeDescriptor::decode(&it.value())?;
            if descriptor.range_id != range_id {
                return Err(corrupt(format!(
                    "descriptor of range {} stored as range {range_id}",
                    descriptor.range_id
                )));
            }
            out.push(descriptor);
        }
        it.next().map_err(storage)?;
    }
    Ok(out)
}

/// Fixes the ranges of a store at its first open and checks them at every later one
/// (replication.md §2 "Static multi-range placement", "Init and open"): returns the descriptors
/// of [`pre_split`]`(split_keys)`, which are now durable in `engine`.
///
/// A store without descriptors that already holds range-id-local keys was created before
/// descriptors existed: it is the single range [`FIRST_RANGE_ID`] over the whole key space and
/// accepts no split keys (its data would otherwise move to ranges whose logs never held it).
///
/// # Errors
/// As [`pre_split`]; `RGN-2009` when `split_keys` differ from the ranges the store was created
/// with; storage errors.
pub fn init_descriptors(
    engine: &LsmEngine,
    split_keys: &[Vec<u8>],
) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let storage = |e| ReplicaError::from(MvccError::from(e));
    let wanted = pre_split(split_keys)?;
    let mut found = read_descriptors(engine)?;
    let persisted = !found.is_empty();
    if !persisted {
        let mut it = engine.iterator(None).map_err(storage)?;
        let area = [LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
        it.seek(&area).map_err(storage)?;
        if it.valid() && it.key().starts_with(&area) {
            found = vec![RangeDescriptor::whole(FIRST_RANGE_ID)];
        }
    }
    if !found.is_empty() && found != wanted {
        return Err(ReplicaError::Log(
            Error::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "the store was created with {} range(s) and is opened with split keys \
                     giving {}; the ranges are fixed at cluster init",
                    found.len(),
                    wanted.len()
                ),
            )
            .with_detail("reason", "range_layout")
            .with_retryable(false),
        ));
    }
    if persisted {
        return Ok(wanted);
    }
    // The first open, or the first one of a store created before descriptors.
    let mut batch = WriteBatch::new();
    for descriptor in &wanted {
        batch.put(&descriptor_key(descriptor.range_id), descriptor.encode());
    }
    engine.write(&batch).map_err(storage)?;
    // The engine has no WAL: flushed before any group opens, so no range ever logs an entry
    // under a layout a crash could forget.
    engine.flush().map_err(storage)?;
    Ok(wanted)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use rustegon_mvcc::{RangeAppliedState, Timestamp, txn_record_key, version_key};

    use super::*;

    fn db(id: u8) -> Vec<u8> {
        vec![NS_USER, 0, 0, 0, 0, id]
    }

    fn put(key: &[u8]) -> ReplicaCommand {
        let mut batch = WriteBatch::new();
        batch.put(key, vec![1]);
        ReplicaCommand::new(Timestamp::new(1, 0), batch)
    }

    #[test]
    fn fr_rep_001_range_descriptor_v1_round_trips_and_refuses_damage() {
        let descriptor = RangeDescriptor {
            range_id: 2,
            start: db(4),
            end: [db(9), vec![0, 0, 0, 7]].concat(),
        };
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] =
            include_bytes!("../tests/fixtures/formats/range_descriptor/1/descriptor.bin");
        assert_eq!(descriptor.encode(), fixture);
        assert_eq!(RangeDescriptor::decode(fixture).unwrap(), descriptor);
        for cut in 0..fixture.len() {
            assert!(
                RangeDescriptor::decode(&fixture[..cut]).is_err(),
                "cut {cut}"
            );
        }
        assert!(RangeDescriptor::decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(RangeDescriptor::decode(&other).is_err(), "unknown version");
        let whole = RangeDescriptor::whole(1);
        assert_eq!(RangeDescriptor::decode(&whole.encode()).unwrap(), whole);
        let inverted = RangeDescriptor {
            range_id: 1,
            start: db(2),
            end: db(1),
        };
        assert!(RangeDescriptor::decode(&inverted.encode()).is_err());
    }

    #[test]
    fn fr_rep_001_pre_split_refuses_keys_that_are_not_boundaries() {
        assert_eq!(pre_split(&[]).unwrap(), [RangeDescriptor::whole(1)]);
        let ranges = pre_split(&[db(2), [db(2), vec![0, 0, 0, 5]].concat(), db(7)]).unwrap();
        assert_eq!(
            ranges.iter().map(|r| r.range_id).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        assert!(ranges[0].start.is_empty() && ranges[3].end.is_empty());
        assert!(ranges.windows(2).all(|pair| pair[0].end == pair[1].start));
        for bad in [
            vec![db(2), db(2)],
            vec![db(3), db(2)],
            vec![vec![0x02, 0, 0, 0, 0, 1]],
            vec![vec![NS_USER, 0, 0, 0]],
            vec![[db(1), vec![b'D']].concat()],
            vec![Vec::new()],
        ] {
            assert!(pre_split(&bad).is_err(), "{bad:?}");
        }
    }

    /// Every engine key of the layout is in exactly one range, whole logical keys together:
    /// the versions and the meta slot of a key, and the record of a transaction anchored at it.
    #[test]
    fn fr_rep_001_every_key_belongs_to_exactly_one_range() {
        let ranges = pre_split(&[db(2), [db(2), vec![0, 0, 0, 5]].concat(), db(7)]).unwrap();
        let mut spans: Vec<Span> = ranges.iter().flat_map(|r| r.spans().unwrap()).collect();
        spans.sort();
        // Together the spans are the layout, without a gap or an overlap.
        assert_eq!(spans[0].0, Vec::<u8>::new());
        assert_eq!(spans.last().unwrap().1, KEYSPACE_END);
        for pair in spans.windows(2) {
            let id_local_gap = pair[0]
                .1
                .starts_with(&[LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER]);
            assert!(
                pair[0].1 == pair[1].0 || (id_local_gap && pair[0].1 < pair[1].0),
                "{pair:02x?}"
            );
        }
        let owner = |cmd: &ReplicaCommand| {
            let owners: Vec<u64> = ranges
                .iter()
                .filter(|r| r.holds(cmd))
                .map(|r| r.range_id)
                .collect();
            assert_eq!(owners.len(), 1, "{cmd:?}: {owners:?}");
            owners[0]
        };
        assert_eq!(owner(&put(&[0x02, b'c'])), 1, "the system namespace");
        // Logical keys around every boundary, a zero byte after the boundary included.
        let collection = |db_id: u8, coll: u8, tail: &[u8]| {
            [&db(db_id)[..], &[0, 0, 0, coll, b'D'], tail].concat()
        };
        for (key, expected) in [
            (collection(1, 9, &[0xFF; 4]), 1),
            (collection(2, 0, &[0x00, 0x00]), 2),
            (collection(2, 4, &[0xFF]), 2),
            (collection(2, 5, &[0x00]), 3),
            (collection(6, 0xFF, &[0xFF]), 3),
            (collection(7, 0, &[]), 4),
            (collection(0xFF, 0xFF, &[0xFF]), 4),
        ] {
            let ts = Timestamp::new(5, 1);
            assert_eq!(owner(&put(&meta_key(&key))), expected, "{key:02x?}");
            assert_eq!(owner(&put(&version_key(&key, ts))), expected, "{key:02x?}");
            let record = meta_key(&txn_record_key(&key, &[0xFF; 16]));
            assert_eq!(owner(&put(&record)), expected, "record of {key:02x?}");
        }
        for range in &ranges {
            let id = range.range_id;
            assert_eq!(owner(&put(&RangeAppliedState::engine_key(id))), id);
            assert_eq!(owner(&put(&descriptor_key(id))), id);
        }
        // A range delete over a boundary is in no single range; one command over two ranges
        // is refused as such, a key past the layout as outside every range.
        let mut batch = WriteBatch::new();
        batch.delete_range(&collection(1, 0, &[]), &collection(2, 0, &[1]));
        let spanning = ReplicaCommand::new(Timestamp::new(1, 0), batch);
        assert!(ranges.iter().all(|r| !r.holds(&spanning)));
        let mut batch = WriteBatch::new();
        batch.put(&collection(1, 0, &[]), vec![1]);
        batch.put(&collection(7, 0, &[]), vec![1]);
        let two = ReplicaCommand::new(Timestamp::new(1, 0), batch);
        let code = |cmd| route(&ranges, cmd).unwrap_err().code();
        assert_eq!(code(&two), ErrorCode::PreconditionFailed);
        assert_eq!(code(&put(&[0x09])), ErrorCode::RangeKeyMismatch);
        assert_eq!(route(&ranges, &put(&collection(2, 5, &[]))).unwrap(), 3);
    }
}
