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
//! **Descriptor v2** (persisted: changes only per implementation-rules.md §6; fixture
//! `tests/fixtures/formats/range_descriptor/2/descriptor.bin`; PD-443), big endian: `version u8
//! (= 2) ‖ range_id u64 ‖ generation u64 ‖ start ‖ end ‖ next_replica_id u64 ‖ count u16 ‖
//! {replica_id u64 ‖ node_id u64 ‖ store_id u64 ‖ type u8}*`, each key `len u32 ‖ bytes`; an
//! empty `start` is the beginning of the key space, an empty `end` its end; type 0 voter, 1
//! learner, 2 non-voter. **Descriptor v1** (fixture `…/range_descriptor/1/descriptor.bin`) is
//! `version u8 (= 1) ‖ range_id u64 ‖ start ‖ end`: still decoded, never written; at open
//! ([`init_descriptors`]) it is rewritten as v2. Stored at the meta slot of the range-id-local
//! key `0x01 'r' range_id 'd'`, and mirrored in the range's meta1 entry ([`meta1_key`], PD-442).
//! Decoders refuse every other shape and never panic.

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    MvccError, ReplicaCommand, ReplicaError,
    key::{LOCAL_PREFIX, txn_record_prefix},
    meta_key,
    replica::LOCAL_RANGE_ID_MARKER,
};
use rustegon_raft::group::Membership;
use rustegon_storage::{BatchOp, DbIterator, LsmEngine, WriteBatch};

/// Format version written for a descriptor.
pub const DESCRIPTOR_FORMAT_VERSION: u8 = 2;
/// The previous format version, still decoded.
pub const DESCRIPTOR_FORMAT_VERSION_1: u8 = 1;
/// Generation of every descriptor of a pre-split, and of a v1 descriptor rewritten as v2; a
/// split or a merge (M6 wave 3) gives its descriptors a higher one.
pub const INITIAL_GENERATION: u64 = 1;
/// Store id of a node's store: a node has one store (an id space kept for several stores).
pub const FIRST_STORE_ID: u64 = 1;
/// Namespace byte of system keys (data-model.md §3.2), below every split key: always range 1.
const NS_SYSTEM: u8 = 0x02;
/// System sub-namespace of the meta1 entries (data-model.md §3.2; PD-442): `0x02 'm'`, free
/// among the sub-namespace bytes in use (database-engine.md "System keys").
pub const META1_SUBTAG: u8 = b'm';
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

/// Role of a replica in its range (descriptor v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaType {
    /// Votes in the range's Raft group.
    Voter = 0,
    /// Receives the log without voting, on its way to becoming a voter.
    Learner = 1,
    /// A permanent non-voting replica (follower reads far from the voters).
    NonVoter = 2,
}

impl ReplicaType {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Voter),
            1 => Some(Self::Learner),
            2 => Some(Self::NonVoter),
            _ => None,
        }
    }
}

/// One replica of a range (descriptor v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicaDescriptor {
    /// Id of the replica in the range's group, never reused within the range.
    pub replica_id: u64,
    /// The node holding it.
    pub node_id: u64,
    /// The store of that node holding it.
    pub store_id: u64,
    /// Its role.
    pub replica_type: ReplicaType,
}

/// One range (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeDescriptor {
    /// The range (= Raft group id).
    pub range_id: u64,
    /// Bumped by every change of the descriptor's bounds or replicas: of two descriptors of
    /// overlapping ranges, the higher generation is the newer one.
    pub generation: u64,
    /// First key of the range; empty for the beginning of the key space.
    pub start: Vec<u8>,
    /// First key past the range; empty for the end of the key space.
    pub end: Vec<u8>,
    /// Id the next replica added to the range gets (above every id of `replicas`).
    pub next_replica_id: u64,
    /// The replicas, at most one per node.
    pub replicas: Vec<ReplicaDescriptor>,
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
        Self::bounded(range_id, Vec::new(), Vec::new())
    }

    /// The range `[start, end)` at [`INITIAL_GENERATION`], without replicas.
    #[must_use]
    pub fn bounded(range_id: u64, start: Vec<u8>, end: Vec<u8>) -> Self {
        Self {
            range_id,
            generation: INITIAL_GENERATION,
            start,
            end,
            next_replica_id: 1,
            replicas: Vec::new(),
        }
    }

    /// `self` with the replicas of `membership`: replica id = node id (PD-300, so no Raft state
    /// changes, PD-443), voters (incoming and outgoing of a joint change) as voters, the other
    /// members as learners, on the node's [`FIRST_STORE_ID`].
    #[must_use]
    pub fn with_membership(mut self, membership: &Membership) -> Self {
        let mut replicas: Vec<ReplicaDescriptor> = Vec::new();
        let lists = [
            (&membership.voters, ReplicaType::Voter),
            (&membership.voters_outgoing, ReplicaType::Voter),
            (&membership.learners, ReplicaType::Learner),
            (&membership.learners_next, ReplicaType::Learner),
        ];
        for (ids, replica_type) in lists {
            for &id in ids {
                if !replicas.iter().any(|r| r.replica_id == id) {
                    replicas.push(ReplicaDescriptor {
                        replica_id: id,
                        node_id: id,
                        store_id: FIRST_STORE_ID,
                        replica_type,
                    });
                }
            }
        }
        replicas.sort_by_key(|r| r.replica_id);
        self.next_replica_id = replicas
            .last()
            .map_or(1, |r| r.replica_id.saturating_add(1));
        self.replicas = replicas;
        self
    }

    /// The descriptor after a membership change applied (PD-671): the replicas of
    /// `membership`, the generation bumped (a split or merge proposed on the old replicas then
    /// applies empty, `trigger_applies`; meta1's generation rule orders the two entries), and
    /// a `next_replica_id` that never goes down.
    #[must_use]
    pub fn after_change(&self, membership: &Membership) -> Self {
        let mut next = self.clone().with_membership(membership);
        next.generation = self.generation.saturating_add(1);
        next.next_replica_id = next.next_replica_id.max(self.next_replica_id);
        next
    }

    /// Whether `node_id` holds a replica of the range (any type).
    #[must_use]
    pub fn lists(&self, node_id: u64) -> bool {
        self.replicas.iter().any(|r| r.node_id == node_id)
    }

    /// The nodes of the range's voters.
    #[must_use]
    pub fn voter_nodes(&self) -> Vec<u64> {
        self.replicas
            .iter()
            .filter(|r| r.replica_type == ReplicaType::Voter)
            .map(|r| r.node_id)
            .collect()
    }

    /// Whether `key` is in `[start, end)` (a logical key, routing).
    #[must_use]
    pub fn contains_key(&self, key: &[u8]) -> bool {
        self.start.as_slice() <= key && (self.end.is_empty() || key < self.end.as_slice())
    }

    /// Whether both descriptors cut the same range (id and bounds, whatever the replicas).
    #[must_use]
    pub fn same_bounds(&self, other: &Self) -> bool {
        (self.range_id, &self.start, &self.end) == (other.range_id, &other.start, &other.end)
    }

    /// Whether the range is the whole key space.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.start.is_empty() && self.end.is_empty()
    }

    /// Encodes the descriptor as v2 (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(35 + self.start.len() + self.end.len() + 25 * self.replicas.len());
        out.push(DESCRIPTOR_FORMAT_VERSION);
        out.extend(self.range_id.to_be_bytes());
        out.extend(self.generation.to_be_bytes());
        for key in [&self.start, &self.end] {
            // A range bound is a key: far below 4 GiB.
            out.extend(u32::try_from(key.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend(key);
        }
        out.extend(self.next_replica_id.to_be_bytes());
        // At most one replica per node: far below 65 536.
        out.extend(
            u16::try_from(self.replicas.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        for r in &self.replicas {
            out.extend(r.replica_id.to_be_bytes());
            out.extend(r.node_id.to_be_bytes());
            out.extend(r.store_id.to_be_bytes());
            out.push(r.replica_type as u8);
        }
        out
    }

    /// Decodes a v2 descriptor, or a v1 one (at [`INITIAL_GENERATION`], without replicas).
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for anything but a well-formed v1 or v2 descriptor: another
    /// version, truncation, trailing bytes, `start >= end`, an unknown replica type, a replica
    /// id of 0, not below `next_replica_id` or repeated, a node holding two replicas (never
    /// panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, ReplicaError> {
        Self::decode_versioned(bytes).map(|(descriptor, _)| descriptor)
    }

    /// [`RangeDescriptor::decode`], with the format version read.
    fn decode_versioned(bytes: &[u8]) -> Result<(Self, u8), ReplicaError> {
        Self::try_decode(bytes).ok_or_else(|| corrupt("range descriptor"))
    }

    fn try_decode(bytes: &[u8]) -> Option<(Self, u8)> {
        fn u64_at(rest: &mut &[u8]) -> Option<u64> {
            let (n, tail) = rest.split_first_chunk::<8>()?;
            *rest = tail;
            Some(u64::from_be_bytes(*n))
        }
        fn key_at(rest: &mut &[u8]) -> Option<Vec<u8>> {
            let (len, tail) = rest.split_first_chunk::<4>()?;
            let (key, tail) =
                tail.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
            *rest = tail;
            Some(key.to_vec())
        }
        let (&version, mut rest) = bytes.split_first()?;
        let range_id = u64_at(&mut rest)?;
        let descriptor = match version {
            DESCRIPTOR_FORMAT_VERSION_1 => {
                let start = key_at(&mut rest)?;
                Self::bounded(range_id, start, key_at(&mut rest)?)
            }
            DESCRIPTOR_FORMAT_VERSION => {
                let generation = u64_at(&mut rest)?;
                let start = key_at(&mut rest)?;
                let mut d = Self::bounded(range_id, start, key_at(&mut rest)?);
                d.generation = generation;
                d.next_replica_id = u64_at(&mut rest)?;
                let (count, tail) = rest.split_first_chunk::<2>()?;
                rest = tail;
                for _ in 0..u16::from_be_bytes(*count) {
                    let replica_id = u64_at(&mut rest)?;
                    let node_id = u64_at(&mut rest)?;
                    let store_id = u64_at(&mut rest)?;
                    let (&kind, tail) = rest.split_first()?;
                    rest = tail;
                    d.replicas.push(ReplicaDescriptor {
                        replica_id,
                        node_id,
                        store_id,
                        replica_type: ReplicaType::from_byte(kind)?,
                    });
                }
                d
            }
            _ => return None,
        };
        let replicas_ok = descriptor.replicas.iter().enumerate().all(|(i, r)| {
            r.replica_id != 0
                && r.replica_id < descriptor.next_replica_id
                && descriptor.replicas[..i]
                    .iter()
                    .all(|o| o.replica_id != r.replica_id && o.node_id != r.node_id)
        });
        let bounds_ok = descriptor.end.is_empty() || descriptor.start < descriptor.end;
        if !rest.is_empty() || !bounds_ok || !replicas_ok {
            return None;
        }
        Some((descriptor, version))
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
        .map(|(pair, range_id)| {
            RangeDescriptor::bounded(range_id, pair[0].to_vec(), pair[1].to_vec())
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

/// The engine key of the meta1 entry of the range ending at `end` (PD-442): the meta slot of
/// `0x02 'm' ‖ end`, the end of the key space (empty `end`) written as `0x04` so that it sorts
/// last. Meta slots keep the order of their logical keys (no logical key continues another
/// with `0x00`, data-model.md §3.2), so the entries are in end-key order.
#[must_use]
pub fn meta1_key(end: &[u8]) -> Vec<u8> {
    meta1_seek_key(if end.is_empty() { &KEYSPACE_END } else { end })
}

/// The meta slot of `0x02 'm' ‖ key`: the first meta1 entry at or after it is the one of the
/// range holding `key`, unless that entry ends exactly at `key`.
fn meta1_seek_key(key: &[u8]) -> Vec<u8> {
    meta_key(&[&[NS_SYSTEM, META1_SUBTAG][..], key].concat())
}

/// Adds to `batch` the write of `descriptor` (v2) at its range's descriptor key. Its meta1
/// entry is written apart, through range 1's log (`meta1`, PD-540 (d)): the descriptor is the
/// range's own state, meta1 the cluster's index of it.
pub fn put_descriptor(batch: &mut WriteBatch, descriptor: &RangeDescriptor) {
    batch.put(&descriptor_key(descriptor.range_id), descriptor.encode());
}

/// The read path of the meta1 entries (range cache, router): local engine reads on a node that
/// holds range 1, reads through its leaseholder otherwise (`meta1`, PD-620).
pub trait MetaReader: Send + Sync {
    /// The descriptors of the meta1 entries whose end is past `key` (empty end last), in key
    /// order, at most `limit`. May come from a replica of range 1 that lags (a local
    /// follower): the routing checks every key where it is served (`RGN-3003`).
    ///
    /// # Errors
    /// Storage and transport errors; [`MvccError::Corruption`] for an undecodable entry.
    fn scan_meta(&self, key: &[u8], limit: usize) -> Result<Vec<RangeDescriptor>, ReplicaError>;

    /// As [`MetaReader::scan_meta`], read where range 1 is current: on its leaseholder. The
    /// range cache uses it after `RGN-3003` once the first read came back too old. The default
    /// is [`MetaReader::scan_meta`] (a reader that is the authority, an engine in tests).
    ///
    /// # Errors
    /// As [`MetaReader::scan_meta`].
    fn scan_meta_fresh(
        &self,
        key: &[u8],
        limit: usize,
    ) -> Result<Vec<RangeDescriptor>, ReplicaError> {
        self.scan_meta(key, limit)
    }
}

impl MetaReader for LsmEngine {
    fn scan_meta(&self, key: &[u8], limit: usize) -> Result<Vec<RangeDescriptor>, ReplicaError> {
        let storage = |e| ReplicaError::from(MvccError::from(e));
        let prefix = [NS_SYSTEM, META1_SUBTAG];
        let mut out = Vec::new();
        let mut it = prefix_iterator(self, &prefix)?;
        let from = meta1_seek_key(key);
        it.seek(&from).map_err(storage)?;
        while out.len() < limit && it.valid() && it.key().starts_with(&prefix) {
            let entry = it.key().to_vec();
            // The range ending at `key` does not hold it.
            if entry != from {
                let descriptor = RangeDescriptor::decode(&it.value())?;
                if meta1_key(&descriptor.end) != entry {
                    return Err(corrupt(format!(
                        "meta1 entry {entry:02x?} holds the descriptor of range {}",
                        descriptor.range_id
                    )));
                }
                out.push(descriptor);
            }
            it.next().map_err(storage)?;
        }
        Ok(out)
    }
}

/// An iterator over the keys of `engine` starting with `prefix` (not ending in `0xFF`). Bounded:
/// it never loads a block that only holds other keys, so a node opens although a block of
/// user data is corrupt (ADR-052).
pub(crate) fn prefix_iterator(
    engine: &LsmEngine,
    prefix: &[u8],
) -> Result<DbIterator, ReplicaError> {
    let mut end = prefix.to_vec();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    Ok(engine
        .iterator_within(prefix, &end, None, None)
        .map_err(MvccError::from)?)
}

/// The descriptors persisted in `engine` with their format version, in range id order.
fn read_stored(engine: &LsmEngine) -> Result<Vec<(RangeDescriptor, u8)>, ReplicaError> {
    let storage = |e| ReplicaError::from(MvccError::from(e));
    let mut out = Vec::new();
    let area = [LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    let mut it = prefix_iterator(engine, &area)?;
    it.seek(&area).map_err(storage)?;
    while it.valid() && it.key().starts_with(&area) {
        let id = it.key().get(2..10).and_then(|id| id.try_into().ok());
        if let Some(range_id) = id.map(u64::from_be_bytes)
            && it.key() == descriptor_key(range_id)
        {
            let (descriptor, version) = RangeDescriptor::decode_versioned(&it.value())?;
            if descriptor.range_id != range_id {
                return Err(corrupt(format!(
                    "descriptor of range {} stored as range {range_id}",
                    descriptor.range_id
                )));
            }
            out.push((descriptor, version));
        }
        it.next().map_err(storage)?;
    }
    Ok(out)
}

/// The descriptors persisted in `engine`, in range id order.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable descriptor or one stored under
/// another range's key.
pub fn read_descriptors(engine: &LsmEngine) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    Ok(read_stored(engine)?.into_iter().map(|(d, _)| d).collect())
}

/// Fixes the ranges of a store at its first open and checks them at every later one
/// (replication.md §2 "Static multi-range placement", "Init and open"): returns the descriptors
/// of [`pre_split`]`(split_keys)`, which are now durable in `engine` as v2 with their meta1
/// entries.
///
/// A new range's replicas are those of `bootstrap`, the configuration its group starts with.
/// A store without descriptors that already holds range-id-local keys was created before
/// descriptors existed: it is the single range [`FIRST_RANGE_ID`] over the whole key space and
/// accepts no split keys (its data would otherwise move to ranges whose logs never held it).
/// A v1 descriptor is rewritten as v2 with the replicas of its range's current configuration
/// (the last applied membership change, otherwise `bootstrap`), and a store without meta1
/// entries (created before them, PD-442) gets them: in both cases nothing of the Raft state
/// changes (replica id = node id, PD-443).
///
/// # Errors
/// As [`pre_split`]; `RGN-2009` when `split_keys` differ from the ranges the store was created
/// with; storage errors.
pub fn init_descriptors(
    engine: &LsmEngine,
    split_keys: &[Vec<u8>],
    bootstrap: &Membership,
) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    let storage = |e| ReplicaError::from(MvccError::from(e));
    let wanted = pre_split(split_keys)?;
    let mut found = read_stored(engine)?;
    // Splits or merges changed the ranges since the init (`range_split`): the persisted
    // descriptors are the layout now; the split keys only described the first one.
    if found.iter().any(|(d, _)| d.generation > INITIAL_GENERATION) {
        return open_changed_layout(engine, found.into_iter().map(|(d, _)| d).collect());
    }
    let persisted = !found.is_empty();
    if !persisted {
        let area = [LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
        let mut it = prefix_iterator(engine, &area)?;
        it.seek(&area).map_err(storage)?;
        if it.valid() && it.key().starts_with(&area) {
            found = vec![(RangeDescriptor::whole(FIRST_RANGE_ID), 0)];
        }
    }
    let same_layout = found.len() == wanted.len()
        && found
            .iter()
            .zip(&wanted)
            .all(|((f, _), w)| f.same_bounds(w));
    if !found.is_empty() && !same_layout {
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
    // The descriptors to keep (v2 already) or to write now (new, pre-descriptor or v1).
    let mut descriptors = Vec::with_capacity(wanted.len());
    let mut rewrite = !persisted;
    for (i, w) in wanted.into_iter().enumerate() {
        if let Some((d, DESCRIPTOR_FORMAT_VERSION)) = found.get(i) {
            descriptors.push(d.clone());
        } else {
            rewrite = true;
            let current = crate::raft_apply::read_membership(engine, w.range_id)?;
            descriptors.push(w.with_membership(current.as_ref().unwrap_or(bootstrap)));
        }
    }
    // Meta1 entries of the initial layout (`meta1` module docs, bootstrap rule): written
    // through the generation rule, so that an entry range 1's log already made newer (this
    // store applied range 1 further than the other ranges) is never replaced, and the same on
    // every node, so that the replicas of range 1 start alike.
    let meta = match crate::meta1::resolve(engine, &descriptors) {
        // Entries already there but in a corrupt block: range 1 rebuilds them from its leader
        // (ADR-052); refusing to open would keep the node from ever doing it.
        Err(ReplicaError::Mvcc(e)) if !rewrite && e.code() == ErrorCode::StorageCorruption => {
            return Ok(descriptors);
        }
        meta => meta?,
    };
    if !rewrite && meta.is_empty() {
        return Ok(descriptors);
    }
    // The first open, the first one of a store created before descriptors, before v2 or
    // before meta1: one batch, so a crash leaves all of it or none (redone at the next open).
    let mut batch = meta;
    if rewrite {
        for descriptor in &descriptors {
            put_descriptor(&mut batch, descriptor);
        }
    }
    engine.write(&batch).map_err(storage)?;
    // The engine has no WAL: flushed before any group opens, so no range ever logs an entry
    // under a layout a crash could forget.
    engine.flush().map_err(storage)?;
    Ok(descriptors)
}

/// The ranges of a store whose layout splits or merges changed (replication.md §2 "Splits and
/// merges", "Restart"): the persisted descriptors, less those a merge subsumed whose
/// destruction a crash interrupted, plus the ranges a snapshot taught this replica about and
/// that hold nothing yet.
///
/// - Of two overlapping descriptors the lower generation is stale (a split writes both of its
///   descriptors in one batch, so only a merge leaves an overlap): its range-id-local keys
///   are deleted. Unless the survivor's last trigger is that merge and the stale range had
///   applied its freeze, the survivor is marked for a snapshot (`range_split`): its copy of
///   the stale range's keys may lack writes.
/// - A key no persisted descriptor holds was split off a range while this replica was behind
///   and learnt from a snapshot (`raft_replica` admin module): the split-off records give the
///   ranges to open empty there; nothing of them is persisted until their own snapshot.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for undecodable records.
fn open_changed_layout(
    engine: &LsmEngine,
    mut stored: Vec<RangeDescriptor>,
) -> Result<Vec<RangeDescriptor>, ReplicaError> {
    use crate::range_split::{
        Trigger, destroy_batch, mark_needs_snapshot, read_split_offs, read_trigger,
    };
    let storage = |e| ReplicaError::from(MvccError::from(e));
    let overlaps = |a: &RangeDescriptor, b: &RangeDescriptor| {
        (a.end.is_empty() || b.start < a.end) && (b.end.is_empty() || a.start < b.end)
    };
    stored.sort_by_key(|d| std::cmp::Reverse(d.generation));
    let mut kept: Vec<RangeDescriptor> = Vec::new();
    let mut batch = WriteBatch::new();
    for d in stored {
        let Some(winner) = kept.iter().find(|k| overlaps(k, &d)) else {
            kept.push(d);
            continue;
        };
        let applied = rustegon_mvcc::replica::read_applied_state(engine, d.range_id)?;
        let taken_over = matches!(
            read_trigger(engine, winner.range_id)?,
            Some(Trigger::Merge { right, freeze_index, .. })
                if right == d.range_id && applied.applied_index >= freeze_index
        );
        if !taken_over {
            mark_needs_snapshot(&mut batch, winner.range_id);
        }
        for op in destroy_batch(d.range_id).ops() {
            if let BatchOp::DeleteRange(start, end) = op {
                batch.delete_range(start, end);
            }
        }
    }
    kept.sort_by(|a, b| a.start.cmp(&b.start));
    let mut placeholders: Vec<RangeDescriptor> = Vec::new();
    let mut records = Vec::new();
    for d in &kept {
        records.extend(read_split_offs(engine, d.range_id)?);
    }
    records.sort_by_key(|d| std::cmp::Reverse(d.generation));
    for record in records {
        let taken = kept
            .iter()
            .chain(&placeholders)
            .any(|d| d.range_id == record.range_id || overlaps(d, &record));
        if !taken {
            placeholders.push(record);
        }
    }
    if !batch.is_empty() {
        engine.write(&batch).map_err(storage)?;
        engine.flush().map_err(storage)?;
    }
    kept.extend(placeholders);
    kept.sort_by_key(|d| d.range_id);
    Ok(kept)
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
    fn fr_rep_001_range_descriptor_v1_is_still_decoded_and_refuses_damage() {
        let descriptor = RangeDescriptor::bounded(2, db(4), [db(9), vec![0, 0, 0, 7]].concat());
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] =
            include_bytes!("../tests/fixtures/formats/range_descriptor/1/descriptor.bin");
        assert_eq!(
            RangeDescriptor::decode_versioned(fixture).unwrap(),
            (descriptor, DESCRIPTOR_FORMAT_VERSION_1)
        );
        for cut in 0..fixture.len() {
            assert!(
                RangeDescriptor::decode(&fixture[..cut]).is_err(),
                "cut {cut}"
            );
        }
        assert!(RangeDescriptor::decode(&[fixture, &[0][..]].concat()).is_err());
        for version in [0, 3, 0xFF] {
            let mut other = fixture.to_vec();
            other[0] = version;
            assert!(
                RangeDescriptor::decode(&other).is_err(),
                "version {version}"
            );
        }
        // v1 with `start >= end`.
        let mut inverted = vec![1];
        inverted.extend(1u64.to_be_bytes());
        for key in [db(2), db(1)] {
            inverted.extend(6u32.to_be_bytes());
            inverted.extend(key);
        }
        assert!(RangeDescriptor::decode(&inverted).is_err());
    }

    fn fixture_v2() -> RangeDescriptor {
        let replica = |replica_id, node_id, store_id, replica_type| ReplicaDescriptor {
            replica_id,
            node_id,
            store_id,
            replica_type,
        };
        RangeDescriptor {
            range_id: 2,
            generation: 3,
            start: db(4),
            end: [db(9), vec![0, 0, 0, 7]].concat(),
            next_replica_id: 6,
            replicas: vec![
                replica(1, 1, 1, ReplicaType::Voter),
                replica(4, 7, 1, ReplicaType::Learner),
                replica(5, 9, 2, ReplicaType::NonVoter),
            ],
        }
    }

    #[test]
    fn fr_shd_001_range_descriptor_v2_round_trips_with_fixture() {
        let descriptor = fixture_v2();
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] =
            include_bytes!("../tests/fixtures/formats/range_descriptor/2/descriptor.bin");
        assert_eq!(descriptor.encode(), fixture);
        assert_eq!(
            RangeDescriptor::decode_versioned(fixture).unwrap(),
            (descriptor, DESCRIPTOR_FORMAT_VERSION)
        );
        for whole in [
            RangeDescriptor::whole(1),
            RangeDescriptor::whole(1).with_membership(&Membership::voters([3, 1, 2])),
        ] {
            assert_eq!(RangeDescriptor::decode(&whole.encode()).unwrap(), whole);
        }
    }

    /// Every malformed shape of a v2 descriptor is refused, none panics.
    #[test]
    fn fr_shd_001_range_descriptor_v2_refuses_every_malformed_shape() {
        let fixture = fixture_v2().encode();
        for cut in 0..fixture.len() {
            assert!(
                RangeDescriptor::decode(&fixture[..cut]).is_err(),
                "cut {cut}"
            );
        }
        assert!(
            RangeDescriptor::decode(&[&fixture[..], &[0]].concat()).is_err(),
            "trailing byte"
        );
        let refused = |what: &str, change: &dyn Fn(&mut RangeDescriptor)| {
            let mut d = fixture_v2();
            change(&mut d);
            assert!(RangeDescriptor::decode(&d.encode()).is_err(), "{what}");
        };
        refused("start >= end", &|d| d.end = d.start.clone());
        refused("end below start", &|d| d.end = db(1));
        refused("replica id 0", &|d| d.replicas[0].replica_id = 0);
        refused("replica id not below next", &|d| d.next_replica_id = 5);
        refused("replica id repeated", &|d| d.replicas[1].replica_id = 1);
        refused("two replicas on one node", &|d| d.replicas[2].node_id = 7);
        // Byte-level shapes the struct cannot express.
        let mut kind = fixture.clone();
        *kind.last_mut().unwrap() = 3;
        assert!(
            RangeDescriptor::decode(&kind).is_err(),
            "unknown replica type"
        );
        let count_at = fixture.len() - 3 * 25 - 2;
        for count in [2u16, 4, u16::MAX] {
            let mut other = fixture.clone();
            other[count_at..count_at + 2].copy_from_slice(&count.to_be_bytes());
            assert!(RangeDescriptor::decode(&other).is_err(), "count {count}");
        }
        let mut long_key = fixture.clone();
        long_key[17..21].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(RangeDescriptor::decode(&long_key).is_err(), "key length");
        assert!(RangeDescriptor::decode(&[]).is_err(), "empty");
    }

    #[test]
    fn fr_shd_001_replicas_from_a_joint_membership() {
        let membership = Membership {
            voters: vec![4, 2],
            learners: vec![5],
            voters_outgoing: vec![2, 3],
            learners_next: vec![3],
            auto_leave: true,
        };
        let d = RangeDescriptor::whole(1).with_membership(&membership);
        let kinds: Vec<(u64, ReplicaType)> = d
            .replicas
            .iter()
            .map(|r| (r.replica_id, r.replica_type))
            .collect();
        assert_eq!(
            kinds,
            [
                (2, ReplicaType::Voter),
                (3, ReplicaType::Voter),
                (4, ReplicaType::Voter),
                (5, ReplicaType::Learner)
            ]
        );
        assert!(d.replicas.iter().all(|r| r.node_id == r.replica_id));
        assert_eq!(d.next_replica_id, 6);
    }

    fn owner_of(ranges: &[RangeDescriptor], key: &[u8]) -> u64 {
        route(ranges, &put(key)).unwrap()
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
        // The meta1 entries are in range 1, with the other system keys.
        for range in &ranges {
            assert_eq!(owner_of(&ranges, &meta1_key(&range.end)), 1);
        }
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
