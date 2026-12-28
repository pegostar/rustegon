// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! One Raft group (the replicas of one range) over raft-rs, on the node's shared [`LogStore`]
//! (ADR-008, replication.md §1–§3; FR-REP-001).
//!
//! [`RaftGroup`] is sans-IO and synchronous, like raft-rs's `RawNode` that it wraps: the driver
//! calls [`RaftGroup::tick`], [`RaftGroup::step`] and [`RaftGroup::propose`], then takes the work
//! in two phases so that many groups share one `fdatasync` (replication.md §2, group commit):
//!
//! 1. [`RaftGroup::ready`] adds what must be durable (entries, hard state) to a [`LogBatch`]
//!    shared by every ready group and returns the messages that may leave before the sync
//!    (a leader replicates in parallel with its own write, §3) and the committed entries.
//! 2. After `LogStore::write(&batch)` returned, [`RaftGroup::advance`] returns the messages
//!    that promise durability (votes, append acknowledgements) and further committed entries.
//!
//! No raft-rs or `protobuf` type is part of this module's API (PD-002): the library can be
//! replaced behind it, and nothing persisted has its encoding. A log entry's payload is
//! either empty (the entry a new leader appends), a command (first byte = its format version,
//! never [`MEMBERSHIP_TAG`]; replication.md "Command format v1") or a membership change
//! (below). raft-rs keeps the kind of an entry outside its data; the payload's first byte
//! carries it here, so the log store format is unchanged.
//!
//! **Membership change payload v1**: `0x80 ‖ count u8 ‖ (kind u8 ‖ replica u64 BE)*`, kind
//! 1 = add voter, 2 = add learner, 3 = remove. `count = 0` leaves a joint configuration (the
//! entry raft-rs appends by itself after a joint change). More than one change is applied by
//! joint consensus.
//!
//! A member that applies a membership change dropping it is *removed*: every later call fails
//! with [`GroupError::Removed`] and the driver destroys the replica (and never reopens it).
//! raft-rs must not be stepped in that state (a removed leader panics on the next append
//! response). A replica that is not a member *yet* is not removed: a new replica opens with
//! the configuration at its applied index (the bootstrap one for an empty log) and replays
//! the log up to its own addition.
//!
//! **Flow control** (replication.md §7 "Flow control"; TC-REP-014, TC-REP-015, PD-400): as
//! leader, a replica sends a follower at most [`GroupOptions::max_inflight_bytes`] of log
//! entries beyond that follower's match index. raft-rs 0.7 only bounds the *number* of appends
//! in flight (256, of up to 1 MiB of entries each, PD-440), so the bound is enforced here, on
//! the messages raft-rs produced: an append is cut before its first new entry that would exceed
//! it, possibly to no entries (same previous index and term, so it is still a valid append).
//! raft-rs believes the entries sent;
//! the follower, missing them, rejects the next append that follows them and raft-rs resends
//! from the follower's last index (probe, then replicate), exactly as after a message the
//! network lost, which Raft tolerates. Nothing else changes: what is committed, when, and by
//! whom.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use raft::{
    Config, GetEntriesContext, RaftState, RawNode, SnapshotStatus as RaftSnapshotStatus, StateRole,
    Storage,
    eraftpb::{
        ConfChangeSingle, ConfChangeType, ConfChangeV2, ConfState, Entry as RaftEntry, EntryType,
        HardState as RaftHardState, Message, MessageType, Snapshot,
    },
};

use crate::{
    logstore::{HardState, LogBatch, LogStore, LogStoreError},
    snapshot::{SnapshotData, SnapshotSource, SnapshotStatus, truncation_index},
};

/// First payload byte of a membership change entry (module docs).
pub const MEMBERSHIP_TAG: u8 = 0x80;

/// Format version of a persisted [`Membership`].
pub const MEMBERSHIP_FORMAT_VERSION: u8 = 1;

/// Largest number of changes in one membership change (fits the `count` byte).
const MAX_CHANGES: usize = 255;

/// Payload bytes raft-rs puts in one append beyond its first entry (`max_size_per_msg`): 1 MiB,
/// as a snapshot chunk (replication.md §2 "Peer frames").
const MAX_APPEND_BYTES: u64 = 1 << 20;

/// The node's log store as shared by its groups and its driver.
pub type SharedLog = Arc<Mutex<LogStore>>;

/// Errors of a [`RaftGroup`].
#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    /// Proposals are made on the leader only; `leader` is the one this replica knows.
    #[error("replica is not the leader (known leader: {leader:?})")]
    NotLeader {
        /// The leader of the current term, if known.
        leader: Option<u64>,
    },
    /// This replica is no longer a member of its group (module docs).
    #[error("replica was removed from its group")]
    Removed,
    /// A proposal, message or stored entry this group cannot accept.
    #[error("invalid {0}")]
    Invalid(String),
    /// The log store failed.
    #[error(transparent)]
    Log(#[from] LogStoreError),
    /// raft-rs refused the operation.
    #[error("raft: {0}")]
    Raft(String),
}

impl From<raft::Error> for GroupError {
    fn from(e: raft::Error) -> Self {
        GroupError::Raft(e.to_string())
    }
}

/// Result of a group operation.
pub type Result<T> = std::result::Result<T, GroupError>;

/// One step of a membership change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// Adds a voter, or promotes a learner.
    AddVoter(u64),
    /// Adds a learner, or demotes a voter.
    AddLearner(u64),
    /// Removes a replica.
    Remove(u64),
}

/// The configuration of a group: who votes and who only receives the log (replication.md §1).
/// `voters_outgoing`, `learners_next` and `auto_leave` are set only during a joint change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Membership {
    /// Voters (of the incoming configuration during a joint change).
    pub voters: Vec<u64>,
    /// Learners.
    pub learners: Vec<u64>,
    /// Voters of the outgoing configuration during a joint change.
    pub voters_outgoing: Vec<u64>,
    /// Outgoing voters that become learners when the joint change ends.
    pub learners_next: Vec<u64>,
    /// The joint configuration is left automatically.
    pub auto_leave: bool,
}

impl Membership {
    /// A configuration of voters only.
    #[must_use]
    pub fn voters(voters: impl Into<Vec<u64>>) -> Self {
        Self {
            voters: voters.into(),
            ..Self::default()
        }
    }

    /// Whether `replica` is part of the configuration in any role.
    #[must_use]
    pub fn contains(&self, replica: u64) -> bool {
        self.lists().iter().any(|ids| ids.contains(&replica))
    }

    /// Encodes the configuration as persisted with a range's applied state (replication.md §2,
    /// "Membership value v1"): `version u8 (= 1) ‖ voters ‖ learners ‖ voters_outgoing ‖
    /// learners_next ‖ auto_leave u8`, each list `count u32 BE ‖ replica u64 BE *`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![MEMBERSHIP_FORMAT_VERSION];
        for ids in self.lists() {
            // A configuration holds a handful of replicas; the count cannot exceed u32.
            out.extend(u32::try_from(ids.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend(ids.iter().flat_map(|id| id.to_be_bytes()));
        }
        out.push(u8::from(self.auto_leave));
        out
    }

    /// Decodes a v1 configuration.
    ///
    /// # Errors
    /// [`GroupError::Invalid`] for an unknown version, truncation, trailing bytes or an
    /// `auto_leave` byte other than 0 or 1 (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = || GroupError::Invalid("membership value".to_owned());
        let Some((&MEMBERSHIP_FORMAT_VERSION, mut rest)) = bytes.split_first() else {
            return Err(bad());
        };
        let mut lists: [Vec<u64>; 4] = Default::default();
        for list in &mut lists {
            let (count, tail) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
            let count = u32::from_be_bytes(*count) as usize;
            let ids = tail.as_chunks::<8>().0.get(..count).ok_or_else(bad)?;
            *list = ids.iter().map(|id| u64::from_be_bytes(*id)).collect();
            rest = &tail[8 * count..];
        }
        let &[auto_leave @ (0 | 1)] = rest else {
            return Err(bad());
        };
        let [voters, learners, voters_outgoing, learners_next] = lists;
        Ok(Self {
            voters,
            learners,
            voters_outgoing,
            learners_next,
            auto_leave: auto_leave == 1,
        })
    }

    fn lists(&self) -> [&Vec<u64>; 4] {
        [
            &self.voters,
            &self.learners,
            &self.voters_outgoing,
            &self.learners_next,
        ]
    }

    pub(crate) fn to_conf_state(&self) -> ConfState {
        let mut cs = ConfState::default();
        cs.set_voters(self.voters.clone());
        cs.set_learners(self.learners.clone());
        cs.set_voters_outgoing(self.voters_outgoing.clone());
        cs.set_learners_next(self.learners_next.clone());
        cs.set_auto_leave(self.auto_leave);
        cs
    }

    pub(crate) fn from_conf_state(cs: &ConfState) -> Self {
        Self {
            voters: cs.get_voters().to_vec(),
            learners: cs.get_learners().to_vec(),
            voters_outgoing: cs.get_voters_outgoing().to_vec(),
            learners_next: cs.get_learners_next().to_vec(),
            auto_leave: cs.get_auto_leave(),
        }
    }
}

/// Encodes a membership change payload (module docs). An empty `changes` leaves a joint
/// configuration.
///
/// # Errors
/// [`GroupError::Invalid`] for more than 255 changes.
pub fn encode_changes(changes: &[Change]) -> Result<Vec<u8>> {
    let count = u8::try_from(changes.len()).map_err(|_| {
        GroupError::Invalid(format!("membership change of {} steps", changes.len()))
    })?;
    let mut out = Vec::with_capacity(2 + 9 * changes.len());
    out.extend([MEMBERSHIP_TAG, count]);
    for change in changes {
        let (kind, replica) = match *change {
            Change::AddVoter(r) => (1u8, r),
            Change::AddLearner(r) => (2, r),
            Change::Remove(r) => (3, r),
        };
        out.push(kind);
        out.extend(replica.to_be_bytes());
    }
    Ok(out)
}

/// Writes the **init entry** of a new group on the replica that initializes it
/// (replication.md §2 "Cluster init and join"; FR-REP-001, PD-380): entry 1 of term 1, the
/// membership change `AddVoter(replica)`, committed by this replica alone (nobody else holds
/// anything of the group yet). Every replica of a group initialized this way, this one
/// included, opens with an **empty** bootstrap configuration, so a replica that joins later
/// and replays the log from entry 1 computes the same configurations as the others: there is
/// no bootstrap configuration to get wrong. Returns `false`, writing nothing, when the group's
/// log is not new (a restart of the initializing node).
///
/// # Errors
/// [`GroupError::Invalid`] for replica id 0; [`GroupError::Log`].
pub fn init_group(log: &SharedLog, group: u64, replica: u64) -> Result<bool> {
    if replica == 0 {
        return Err(GroupError::Invalid("replica id 0".to_owned()));
    }
    let mut log = lock(log);
    if log.last_index(group) != 0 || log.hard_state(group) != HardState::default() {
        return Ok(false);
    }
    let mut batch = LogBatch::new();
    batch
        .append(group, 1, 1, encode_changes(&[Change::AddVoter(replica)])?)
        .set_hard_state(
            group,
            HardState {
                term: 1,
                vote: 0,
                commit: 1,
            },
        );
    log.write(&batch)?;
    Ok(true)
}

/// Decodes a membership change payload.
///
/// # Errors
/// [`GroupError::Invalid`] for anything but a well-formed payload (never panics).
pub fn decode_changes(payload: &[u8]) -> Result<Vec<Change>> {
    let bad = || GroupError::Invalid("membership change payload".to_owned());
    let [MEMBERSHIP_TAG, count, rest @ ..] = payload else {
        return Err(bad());
    };
    if rest.len() != usize::from(*count) * 9 {
        return Err(bad());
    }
    rest.as_chunks::<9>()
        .0
        .iter()
        .map(|[kind, id @ ..]| {
            let replica = u64::from_be_bytes(*id);
            match kind {
                1 => Ok(Change::AddVoter(replica)),
                2 => Ok(Change::AddLearner(replica)),
                3 => Ok(Change::Remove(replica)),
                _ => Err(bad()),
            }
        })
        .collect()
}

fn conf_change(changes: &[Change]) -> ConfChangeV2 {
    let mut cc = ConfChangeV2::default();
    let singles: Vec<ConfChangeSingle> = changes
        .iter()
        .map(|change| {
            let (kind, replica) = match *change {
                Change::AddVoter(r) => (ConfChangeType::AddNode, r),
                Change::AddLearner(r) => (ConfChangeType::AddLearnerNode, r),
                Change::Remove(r) => (ConfChangeType::RemoveNode, r),
            };
            let mut single = ConfChangeSingle::default();
            single.set_change_type(kind);
            single.set_node_id(replica);
            single
        })
        .collect();
    cc.set_changes(singles.into());
    cc
}

/// A committed log entry, handed out once, in log order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Committed {
    /// The empty entry of a new leader: nothing to apply, the applied index advances.
    Empty {
        /// Log index.
        index: u64,
        /// Term.
        term: u64,
    },
    /// A command (an evaluated write batch, replication.md §3).
    Command {
        /// Log index.
        index: u64,
        /// Term.
        term: u64,
        /// The proposed payload.
        payload: Vec<u8>,
    },
    /// A membership change; `membership` is the configuration in force from this entry on and
    /// must be persisted with the applied index (it is what [`GroupOptions::membership`] takes
    /// at the next open).
    Membership {
        /// Log index.
        index: u64,
        /// Term.
        term: u64,
        /// The resulting configuration.
        membership: Membership,
    },
}

impl Committed {
    /// Log index of the entry.
    #[must_use]
    pub fn index(&self) -> u64 {
        match self {
            Self::Empty { index, .. }
            | Self::Command { index, .. }
            | Self::Membership { index, .. } => *index,
        }
    }
}

/// A Raft message for another replica of the group. Opaque: the peer transport converts it to
/// the wire format field by field (PD-002: never through the `protobuf` 2 decoder).
#[derive(Debug, Clone, PartialEq)]
pub struct PeerMessage(pub(crate) Message);

impl PeerMessage {
    /// Sending replica.
    #[must_use]
    pub fn from(&self) -> u64 {
        self.0.get_from()
    }

    /// Receiving replica.
    #[must_use]
    pub fn to(&self) -> u64 {
        self.0.get_to()
    }

    /// Term of the message.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.0.get_term()
    }

    /// Log index the message refers to.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.0.get_index()
    }

    /// The entries an append carries: `(index, payload bytes)`; empty for other messages.
    #[must_use]
    pub fn entries(&self) -> Vec<(u64, u64)> {
        self.0
            .get_entries()
            .iter()
            .map(|e| (e.get_index(), entry_bytes(e)))
            .collect()
    }

    /// The raft message type's name (e.g. `MsgTimeoutNow`), for diagnostics.
    #[must_use]
    pub fn kind(&self) -> String {
        format!("{:?}", self.0.get_msg_type())
    }

    /// Whether the message is a heartbeat or a heartbeat response.
    #[must_use]
    pub fn is_heartbeat(&self) -> bool {
        matches!(
            self.0.get_msg_type(),
            MessageType::MsgHeartbeat | MessageType::MsgHeartbeatResponse
        )
    }

    /// Whether only a leader sends this message (an append, a heartbeat, a snapshot): a store
    /// that holds no replica of the range creates one for it (PD-670), never for a vote or a
    /// response, which any member sends.
    #[must_use]
    pub fn is_from_leader(&self) -> bool {
        matches!(
            self.0.get_msg_type(),
            MessageType::MsgAppend | MessageType::MsgHeartbeat | MessageType::MsgSnapshot
        )
    }

    /// Whether taking the message writes the leader's data here: an append with entries or a
    /// snapshot.
    #[must_use]
    pub fn carries_data(&self) -> bool {
        match self.0.get_msg_type() {
            MessageType::MsgAppend => !self.0.get_entries().is_empty(),
            kind => kind == MessageType::MsgSnapshot,
        }
    }

    /// Whether the message asks for a vote or a pre-vote.
    #[must_use]
    pub fn is_vote_request(&self) -> bool {
        matches!(
            self.0.get_msg_type(),
            MessageType::MsgRequestVote | MessageType::MsgRequestPreVote
        )
    }

    /// Whether the message carries a snapshot: its sender must learn what became of it
    /// ([`RaftGroup::report_snapshot`]). Snapshots do not travel in wire format v1: the peer
    /// transport sends them as a snapshot head and chunks ([`crate::wire`]).
    #[must_use]
    pub fn is_snapshot(&self) -> bool {
        self.0.get_msg_type() == MessageType::MsgSnapshot
    }
}

/// Format version of an encoded [`PeerMessage`].
pub const WIRE_FORMAT_VERSION: u8 = 1;

/// The message types that travel between replicas, with their wire code. Everything else in
/// raft-rs is local to a node (ticks, proposals, quorum checks) or not used yet (snapshots,
/// read index, forwarded leader transfers) and is refused in both directions.
const WIRE_TYPES: [(u8, MessageType); 8] = [
    (3, MessageType::MsgAppend),
    (4, MessageType::MsgAppendResponse),
    (5, MessageType::MsgRequestVote),
    (6, MessageType::MsgRequestVoteResponse),
    (8, MessageType::MsgHeartbeat),
    (9, MessageType::MsgHeartbeatResponse),
    (14, MessageType::MsgTimeoutNow),
    (17, MessageType::MsgRequestPreVote),
];

/// Wire code of the pre-vote response (kept out of [`WIRE_TYPES`] only to keep that array
/// sorted by the numbering raft-rs uses).
const WIRE_PRE_VOTE_RESPONSE: (u8, MessageType) = (18, MessageType::MsgRequestPreVoteResponse);

fn wire_types() -> impl Iterator<Item = (u8, MessageType)> {
    WIRE_TYPES.into_iter().chain([WIRE_PRE_VOTE_RESPONSE])
}

/// Reads big-endian fields off the front of a slice.
struct WireReader<'a>(&'a [u8]);

impl WireReader<'_> {
    fn bad() -> GroupError {
        GroupError::Invalid("peer message".to_owned())
    }

    fn u8(&mut self) -> Result<u8> {
        let (first, rest) = self.0.split_first().ok_or_else(Self::bad)?;
        self.0 = rest;
        Ok(*first)
    }

    fn u64(&mut self) -> Result<u64> {
        let (head, rest) = self.0.split_first_chunk::<8>().ok_or_else(Self::bad)?;
        self.0 = rest;
        Ok(u64::from_be_bytes(*head))
    }

    fn bytes(&mut self) -> Result<Vec<u8>> {
        let (len, rest) = self.0.split_first_chunk::<4>().ok_or_else(Self::bad)?;
        let len = u32::from_be_bytes(*len) as usize;
        let (body, rest) = rest.split_at_checked(len).ok_or_else(Self::bad)?;
        self.0 = rest;
        Ok(body.to_vec())
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| GroupError::Invalid("peer message field of 4 GiB or more".to_owned()))?;
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}

impl PeerMessage {
    /// Encodes the message for the peer transport, **wire format v1** (replication.md §2):
    /// `version u8 (= 1) ‖ type u8 ‖ reject u8 (0 or 1) ‖ to ‖ from ‖ term ‖ log_term ‖ index ‖
    /// commit ‖ commit_term ‖ request_snapshot ‖ reject_hint ‖ priority` (ten `u64 BE`, the
    /// priority as two's complement) `‖ context ‖ entry_count u32 BE ‖ (index u64 ‖ term u64 ‖
    /// payload)*`, `context` and `payload` as `len u32 BE ‖ bytes`; an entry's payload is the
    /// one persisted in the log (module docs), so no raft-rs or `protobuf` encoding is on the
    /// wire (DEC-023).
    ///
    /// # Errors
    /// [`GroupError::Invalid`] for a message type that does not travel (see `WIRE_TYPES`), a
    /// message carrying a snapshot, or a field of 4 GiB or more.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let m = &self.0;
        let code = wire_types()
            .find(|(_, t)| *t == m.get_msg_type())
            .map(|(code, _)| code)
            .filter(|_| m.get_snapshot().is_empty())
            .ok_or_else(|| {
                GroupError::Invalid(format!("peer message {:?} for the wire", m.get_msg_type()))
            })?;
        let mut out = vec![WIRE_FORMAT_VERSION, code, u8::from(m.get_reject())];
        for field in [
            m.get_to(),
            m.get_from(),
            m.get_term(),
            m.get_log_term(),
            m.get_index(),
            m.get_commit(),
            m.get_commit_term(),
            m.get_request_snapshot(),
            m.get_reject_hint(),
        ] {
            out.extend(field.to_be_bytes());
        }
        out.extend(m.get_priority().to_be_bytes());
        put_bytes(&mut out, m.get_context())?;
        let entries = m.get_entries();
        let count = u32::try_from(entries.len())
            .map_err(|_| GroupError::Invalid("peer message with 4 Gi entries".to_owned()))?;
        out.extend(count.to_be_bytes());
        for e in entries {
            out.extend(e.get_index().to_be_bytes());
            out.extend(e.get_term().to_be_bytes());
            put_bytes(&mut out, &to_payload(e)?)?;
        }
        Ok(out)
    }

    /// Decodes a wire format v1 message. The bytes come from another node: every shape but a
    /// well-formed message of a type that travels is refused, and nothing here uses the
    /// `protobuf` decoder (DEC-023).
    ///
    /// # Errors
    /// [`GroupError::Invalid`] (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = WireReader(bytes);
        let bad = WireReader::bad;
        if r.u8()? != WIRE_FORMAT_VERSION {
            return Err(bad());
        }
        let code = r.u8()?;
        let (_, msg_type) = wire_types().find(|(c, _)| *c == code).ok_or_else(bad)?;
        let reject = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(bad()),
        };
        let mut m = Message::default();
        m.set_msg_type(msg_type);
        m.set_reject(reject);
        m.set_to(r.u64()?);
        m.set_from(r.u64()?);
        m.set_term(r.u64()?);
        m.set_log_term(r.u64()?);
        m.set_index(r.u64()?);
        m.set_commit(r.u64()?);
        m.set_commit_term(r.u64()?);
        m.set_request_snapshot(r.u64()?);
        m.set_reject_hint(r.u64()?);
        m.set_priority(i64::from_be_bytes(r.u64()?.to_be_bytes()));
        m.set_context(r.bytes()?.into());
        let (count, rest) = r.0.split_first_chunk::<4>().ok_or_else(bad)?;
        r.0 = rest;
        let mut entries = Vec::new();
        for _ in 0..u32::from_be_bytes(*count) {
            let (index, term) = (r.u64()?, r.u64()?);
            entries.push(to_raft_entry(index, term, r.bytes()?));
        }
        if !r.0.is_empty() {
            return Err(bad());
        }
        m.set_entries(entries.into());
        Ok(Self(m))
    }
}

/// What the driver does after [`RaftGroup::ready`] or [`RaftGroup::advance`].
#[derive(Debug, Default)]
pub struct Output {
    /// Messages to send, in order.
    pub messages: Vec<PeerMessage>,
    /// Entries to apply, in log order.
    pub committed: Vec<Committed>,
    /// A snapshot received from the leader, to install before anything else of this cycle
    /// (replication.md §6): the batch already replaces the log by one positioned after it, and
    /// must not be written before the state machine holds the snapshot.
    pub snapshot: Option<SnapshotData>,
}

/// The second half of a ready cycle, given back to [`RaftGroup::advance`] once the batch
/// filled by [`RaftGroup::ready`] is durable.
#[derive(Debug)]
pub struct Pending(raft::Ready);

/// How a group is opened.
#[derive(Debug, Clone)]
pub struct GroupOptions {
    /// Group id (= range id); the group's key in the log store.
    pub group: u64,
    /// This replica's id, unique in the group and never 0.
    pub replica: u64,
    /// The configuration at `applied` (the bootstrap configuration for a new group).
    pub membership: Membership,
    /// Index of the last applied entry (`RangeAppliedState`); entries above it are handed out
    /// again.
    pub applied: u64,
    /// Ticks without a leader's message before an election.
    pub election_ticks: usize,
    /// Ticks between a leader's heartbeats.
    pub heartbeat_ticks: usize,
    /// The election timeout is drawn from `election_ticks .. election_ticks + jitter` after
    /// every reset; 1 makes it constant (deterministic simulation: raft-rs draws from the
    /// thread RNG).
    pub election_jitter_ticks: usize,
    /// As leader, the bytes of log entries sent to one follower beyond its match index (module
    /// docs, "Flow control"; `raft.max_inflight_bytes`); 0 = no bound.
    pub max_inflight_bytes: u64,
}

/// The entries a leader sent one follower in its term above that follower's match index,
/// each index once: index → payload bytes (module docs, "Flow control").
#[derive(Debug, Default)]
struct Flight {
    entries: BTreeMap<u64, u64>,
    bytes: u64,
}

impl Flight {
    /// Forgets the entries the follower acknowledged.
    fn acknowledged(&mut self, matched: u64) {
        let above = self.entries.split_off(&matched.saturating_add(1));
        let acked = std::mem::replace(&mut self.entries, above);
        self.bytes -= acked.values().sum::<u64>();
    }

    /// How many leading `entries` of an append may leave, recording the new ones it keeps. An
    /// entry already in flight (a resend after a rejection or a probe) or acknowledged costs
    /// nothing: it was counted when first sent. A new one must fit in `limit` beside what is in
    /// flight, except the first when nothing is in flight: it leaves whatever its size, or an
    /// entry larger than the limit would never reach the follower. The append is cut at the
    /// first entry that does not fit (a prefix is still a valid append, PD-440): leaving it
    /// empty instead, a probe carrying new entries behind lost ones was emptied every time and
    /// the follower never caught up. Entries cut from an earlier append were never counted, so
    /// their resend is new.
    fn admit(&mut self, matched: u64, entries: &[RaftEntry], limit: u64) -> usize {
        for (kept, e) in entries.iter().enumerate() {
            let index = e.get_index();
            if index <= matched || self.entries.contains_key(&index) {
                continue;
            }
            let size = entry_bytes(e);
            if self.bytes != 0 && self.bytes.saturating_add(size) > limit {
                return kept;
            }
            self.entries.insert(index, size);
            self.bytes += size;
        }
        entries.len()
    }
}

/// Bytes of an entry as its payload travels and is stored (a membership change carries it in
/// `context`, a command in `data`).
fn entry_bytes(e: &RaftEntry) -> u64 {
    e.get_data().len().max(e.get_context().len()) as u64
}

/// The view of one group's log that raft-rs reads.
struct LogView {
    log: SharedLog,
    group: u64,
    initial: ConfState,
    applied: u64,
    /// Builds the snapshots this replica sends as leader; `None`: it sends none.
    snapshots: Option<Arc<dyn SnapshotSource>>,
}

pub(crate) fn lock(log: &SharedLog) -> MutexGuard<'_, LogStore> {
    // The log store has its own poisoning (a failed write refuses every later one); a panic
    // of another holder leaves it consistent for reads.
    log.lock().unwrap_or_else(PoisonError::into_inner)
}

fn store_error(e: &LogStoreError, compacted: bool) -> raft::Error {
    raft::Error::Store(match e {
        LogStoreError::OutOfRange { .. } if compacted => raft::StorageError::Compacted,
        LogStoreError::OutOfRange { .. } => raft::StorageError::Unavailable,
        other => raft::StorageError::Other(other.to_string().into()),
    })
}

/// A stored payload as the entry raft-rs expects. A membership entry carries its payload as
/// `context` (raft-rs never decodes a stored entry's data, only its type).
fn to_raft_entry(index: u64, term: u64, payload: Vec<u8>) -> RaftEntry {
    let mut e = RaftEntry::default();
    e.set_index(index);
    e.set_term(term);
    if payload.first() == Some(&MEMBERSHIP_TAG) {
        e.set_entry_type(EntryType::EntryConfChangeV2);
        if payload.len() > 2 {
            e.set_data(payload.clone().into());
        }
        e.set_context(payload.into());
    } else {
        e.set_data(payload.into());
    }
    e
}

/// The payload persisted for a raft-rs entry (inverse of [`to_raft_entry`]).
fn to_payload(e: &RaftEntry) -> Result<Vec<u8>> {
    match e.get_entry_type() {
        EntryType::EntryNormal => Ok(e.get_data().to_vec()),
        // The entry raft-rs appends to leave a joint configuration has neither data nor context.
        EntryType::EntryConfChangeV2 if e.get_context().is_empty() => encode_changes(&[]),
        EntryType::EntryConfChangeV2 => Ok(e.get_context().to_vec()),
        EntryType::EntryConfChange => Err(GroupError::Invalid(format!(
            "entry {}: single-step configuration changes are not used",
            e.get_index()
        ))),
    }
}

impl Storage for LogView {
    fn initial_state(&self) -> raft::Result<RaftState> {
        let hs = lock(&self.log).hard_state(self.group);
        let mut hard_state = RaftHardState::default();
        hard_state.set_term(hs.term);
        hard_state.set_vote(hs.vote);
        // The commit index is persisted lazily (with the next batch): an applied entry was
        // committed, and raft-rs refuses an applied index above the commit index.
        hard_state.set_commit(hs.commit.max(self.applied));
        Ok(RaftState {
            hard_state,
            conf_state: self.initial.clone(),
        })
    }

    fn entries(
        &self,
        low: u64,
        high: u64,
        max_size: impl Into<Option<u64>>,
        _context: GetEntriesContext,
    ) -> raft::Result<Vec<RaftEntry>> {
        let log = lock(&self.log);
        let compacted = low < log.first_index(self.group);
        let max_size = max_size.into();
        // raft-rs asks for a follower's whole missing tail and keeps what fits `max_size` (one
        // entry for an append): reading the rest made a learner's catch-up quadratic in the log
        // length and held the log lock meanwhile (M5 chaos run 2026-12-04).
        let high = match max_size {
            Some(max) if max != raft::NO_LIMIT => log.prefix_end(self.group, low, high, max),
            _ => high,
        };
        let stored = log
            .entries(self.group, low, high)
            .map_err(|e| store_error(&e, compacted))?;
        let mut entries: Vec<RaftEntry> = stored
            .into_iter()
            .map(|e| to_raft_entry(e.index, e.term, e.payload))
            .collect();
        raft::util::limit_size(&mut entries, max_size);
        Ok(entries)
    }

    fn term(&self, idx: u64) -> raft::Result<u64> {
        let log = lock(&self.log);
        let compacted = idx.saturating_add(1) < log.first_index(self.group);
        log.term(self.group, idx)
            .map_err(|e| store_error(&e, compacted))
    }

    fn first_index(&self) -> raft::Result<u64> {
        Ok(lock(&self.log).first_index(self.group))
    }

    fn last_index(&self) -> raft::Result<u64> {
        Ok(lock(&self.log).last_index(self.group))
    }

    fn snapshot(&self, request_index: u64, to: u64) -> raft::Result<Snapshot> {
        // raft-rs aborts the process on any other error and on a snapshot at index 0
        // (`prepare_send_snapshot`): every refusal is "temporarily unavailable", which it retries.
        let unavailable = || raft::Error::Store(raft::StorageError::SnapshotTemporarilyUnavailable);
        let Some(source) = &self.snapshots else {
            return Err(unavailable());
        };
        let built = source
            .snapshot(self.group, to)
            .map_err(|e| {
                tracing::warn!(group = self.group, to, error = %e, "no snapshot for a follower");
                unavailable()
            })?
            // Being generated off the pass: raft-rs asks again after the next heartbeat.
            .ok_or_else(unavailable)?;
        if built.index == 0 || built.index < request_index {
            return Err(unavailable());
        }
        let mut snapshot = Snapshot::default();
        let meta = snapshot.mut_metadata();
        meta.set_index(built.index);
        meta.set_term(built.term);
        meta.set_conf_state(
            built
                .membership
                .as_ref()
                .map_or_else(|| self.initial.clone(), Membership::to_conf_state),
        );
        snapshot.set_data(built.data.into());
        Ok(snapshot)
    }
}

/// One replica of one Raft group (module docs).
pub struct RaftGroup {
    raw: RawNode<LogView>,
    group: u64,
    replica: u64,
    /// The hard state as last added to a batch.
    hard_state: HardState,
    /// A commit index learned after the last batch, to persist with the next one.
    commit_dirty: bool,
    membership: Membership,
    removed: bool,
    /// raft-rs panicked inside a call (it does on a log read error): its state is unknown and
    /// the replica must be reopened.
    broken: bool,
    /// Entries up to this index are purged with the next batch (0: nothing asked).
    purge_to: u64,
    /// See [`GroupOptions::max_inflight_bytes`].
    max_inflight_bytes: u64,
    /// As leader in `flight_term`, what each follower has in flight (module docs, "Flow
    /// control").
    flights: BTreeMap<u64, Flight>,
    flight_term: u64,
}

impl std::fmt::Debug for RaftGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftGroup")
            .field("group", &self.group)
            .field("replica", &self.replica)
            .field("term", &self.term())
            .field("leader", &self.leader())
            .field("removed", &self.removed)
            .finish_non_exhaustive()
    }
}

impl RaftGroup {
    /// Opens the replica over its log in `log` (empty for a new group or a new replica).
    ///
    /// # Errors
    /// [`GroupError::Raft`] for options raft-rs refuses (replica id 0, tick counts, an applied
    /// index beyond the log).
    pub fn open(log: SharedLog, options: GroupOptions) -> Result<Self> {
        Self::open_with(log, options, None)
    }

    /// As [`RaftGroup::open`]; as leader, the replica sends the snapshots `snapshots` builds
    /// to followers that need entries it purged (replication.md §6).
    ///
    /// # Errors
    /// As [`RaftGroup::open`].
    pub fn open_with(
        log: SharedLog,
        options: GroupOptions,
        snapshots: Option<Arc<dyn SnapshotSource>>,
    ) -> Result<Self> {
        let hard_state = lock(&log).hard_state(options.group);
        let config = Config {
            id: options.replica,
            election_tick: options.election_ticks,
            heartbeat_tick: options.heartbeat_ticks,
            min_election_tick: options.election_ticks,
            max_election_tick: options.election_ticks + options.election_jitter_ticks.max(1),
            applied: options.applied,
            // Pre-vote keeps a partitioned replica from inflating the term; check-quorum makes
            // a leader without a quorum step down (replication.md §1, §9).
            pre_vote: true,
            check_quorum: true,
            // Several entries per append: with one, a follower paid a log sync per entry and a
            // replica joining a long log fell further behind a busy leader (PD-440). An append
            // still carries any single entry whole, so a frame stays within the 64 MiB entry
            // plus fixed fields (wire::MAX_FRAME_BODY).
            max_size_per_msg: MAX_APPEND_BYTES,
            ..Config::default()
        };
        let view = LogView {
            log,
            group: options.group,
            initial: options.membership.to_conf_state(),
            applied: options.applied,
            snapshots,
        };
        // raft-rs logs through slog; its events are not forwarded yet.
        let logger = slog::Logger::root(slog::Discard, slog::o!());
        let raw = RawNode::new(&config, view, &logger)?;
        Ok(Self {
            raw,
            group: options.group,
            replica: options.replica,
            hard_state,
            commit_dirty: false,
            removed: false,
            broken: false,
            membership: options.membership,
            purge_to: 0,
            max_inflight_bytes: options.max_inflight_bytes,
            flights: BTreeMap::new(),
            flight_term: 0,
        })
    }

    /// Group id.
    #[must_use]
    pub fn group(&self) -> u64 {
        self.group
    }

    /// This replica's id.
    #[must_use]
    pub fn replica(&self) -> u64 {
        self.replica
    }

    /// Current term.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.raw.raft.term
    }

    /// Whether this replica leads its group in the current term.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        !self.removed && self.raw.raft.state == StateRole::Leader
    }

    /// The leader of the current term, if known.
    #[must_use]
    pub fn leader(&self) -> Option<u64> {
        Some(self.raw.raft.leader_id).filter(|id| *id != 0)
    }

    /// The configuration after the last membership entry handed out.
    #[must_use]
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// Whether this replica applied its own removal (module docs).
    #[must_use]
    pub fn is_removed(&self) -> bool {
        self.removed
    }

    fn live(&self) -> Result<()> {
        if self.broken {
            Err(GroupError::Raft(
                "the replica must be reopened after a failure inside raft-rs".to_owned(),
            ))
        } else if self.removed {
            Err(GroupError::Removed)
        } else {
            Ok(())
        }
    }

    /// Runs a call into raft-rs. raft-rs is fail-stop: it panics when its storage fails (a log
    /// read error, `raft_log.rs`) and on states it considers impossible. A panic must not
    /// escape with the group half-updated behind a lock that others will take again: it is
    /// caught here, the group refuses every later call and the caller gets an error, which
    /// the driver treats as fatal (the node reopens its replicas from the log).
    fn guarded<R>(&mut self, call: impl FnOnce(&mut Self) -> Result<R>) -> Result<R> {
        // Only the broken state is refused here: a removed replica still finishes the ready
        // cycle in which it applied its removal (`advance`); each call checks the rest.
        if self.broken {
            self.live()?;
        }
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(self))) {
            Ok(result) => result,
            Err(panic) => {
                self.broken = true;
                let reason = panic
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| panic.downcast_ref::<&str>().copied())
                    .unwrap_or("panic without a message");
                Err(GroupError::Raft(format!("raft-rs stopped: {reason}")))
            }
        }
    }

    fn leading(&self) -> Result<()> {
        self.live()?;
        if self.is_leader() {
            Ok(())
        } else {
            Err(GroupError::NotLeader {
                leader: self.leader(),
            })
        }
    }

    /// As [`Self::leading`], and not handing the leadership over: raft-rs would drop the
    /// proposal, and the caller must see the retryable refusal (`RGN-3001`), the leader to come
    /// being unknown until the transfer completes or aborts.
    fn proposable(&self) -> Result<()> {
        self.leading()?;
        if self.transferring() {
            return Err(GroupError::NotLeader { leader: None });
        }
        Ok(())
    }

    /// Advances the logical clock by one tick (election and heartbeat timers).
    ///
    /// # Errors
    /// [`GroupError::Removed`].
    pub fn tick(&mut self) -> Result<()> {
        self.guarded(Self::tick_inner)
    }

    fn tick_inner(&mut self) -> Result<()> {
        self.live()?;
        self.raw.tick();
        Ok(())
    }

    /// Starts an election now (bootstrap of a new group, tests).
    ///
    /// # Errors
    /// [`GroupError::Removed`]; [`GroupError::Raft`].
    pub fn campaign(&mut self) -> Result<()> {
        self.guarded(Self::campaign_inner)
    }

    fn campaign_inner(&mut self) -> Result<()> {
        self.live()?;
        Ok(self.raw.campaign()?)
    }

    /// Asks the leader for a snapshot at or past this replica's last index (replication.md §6
    /// "Delivery"): the replica's state machine can no longer be trusted to follow its log (an
    /// entry failed to apply). raft-rs stops appending until the snapshot arrives and then
    /// installs it even over a log that matches it. Refused while this replica leads, knows no
    /// leader, has a snapshot pending or its last entry is of an older term: the caller asks
    /// again later.
    ///
    /// # Errors
    /// [`GroupError::Removed`]; [`GroupError::Raft`] for the refusals above.
    pub fn request_snapshot(&mut self) -> Result<()> {
        self.guarded(|g| {
            g.live()?;
            Ok(g.raw.request_snapshot()?)
        })
    }

    /// Whether this replica asked for a snapshot that has not been installed yet.
    #[must_use]
    pub fn snapshot_requested(&self) -> bool {
        self.raw.raft.pending_request_snapshot != raft::INVALID_INDEX
    }

    /// Handles a message from another replica. A message for a replica that no longer exists
    /// or from an older term is dropped by raft-rs, not an error.
    ///
    /// # Errors
    /// [`GroupError::Removed`]; [`GroupError::Invalid`] for a forwarded proposal (proposals are
    /// made on the leader only, so no peer-supplied bytes reach a decoder; PD-002).
    pub fn step(&mut self, message: PeerMessage) -> Result<()> {
        self.guarded(|group| group.step_inner(message))
    }

    fn step_inner(&mut self, message: PeerMessage) -> Result<()> {
        self.live()?;
        if message.0.get_msg_type() == MessageType::MsgPropose {
            return Err(GroupError::Invalid("forwarded proposal".to_owned()));
        }
        // A heartbeat commits up to the leader's view of this replica's log (`min(matched,
        // committed)`). Past this log's end it comes from a leader that has not applied this
        // replica's removal yet, to the empty replica created afresh here after it applied
        // that removal (PD-670): raft-rs would panic on it. Dropped: it commits nothing the
        // log holds, and a leader whose view is current sends a commit within the log.
        if message.0.get_msg_type() == MessageType::MsgHeartbeat
            && message.0.get_commit() > self.raw.raft.raft_log.last_index()
        {
            return Ok(());
        }
        match self.raw.step(message.0) {
            Ok(()) | Err(raft::Error::StepPeerNotFound) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Proposes a command and returns the `(index, term)` it was appended at. It is committed
    /// when it comes back as [`Committed::Command`] with that index and term; an entry of
    /// another term at that index means a leader change dropped it.
    ///
    /// # Errors
    /// [`GroupError::NotLeader`], also while a leader transfer is in progress (raft-rs would
    /// drop the proposal); [`GroupError::Invalid`] for an empty payload or one starting with
    /// [`MEMBERSHIP_TAG`].
    pub fn propose(&mut self, payload: Vec<u8>) -> Result<(u64, u64)> {
        self.guarded(|group| group.propose_inner(payload))
    }

    fn propose_inner(&mut self, payload: Vec<u8>) -> Result<(u64, u64)> {
        self.proposable()?;
        if payload.first().is_none_or(|b| *b == MEMBERSHIP_TAG) {
            return Err(GroupError::Invalid("command payload".to_owned()));
        }
        self.raw.propose(Vec::new(), payload)?;
        // The leader appended the entry at the end of its log, in its term.
        Ok((self.raw.raft.raft_log.last_index(), self.term()))
    }

    /// Proposes a membership change: one step directly, several by joint consensus (left
    /// automatically). At most one change is in flight; raft-rs turns a second one into an
    /// empty entry.
    ///
    /// # Errors
    /// [`GroupError::NotLeader`], also while a leader transfer is in progress;
    /// [`GroupError::Invalid`] for no change or too many; [`GroupError::Raft`].
    pub fn propose_membership(&mut self, changes: &[Change]) -> Result<()> {
        self.guarded(|group| group.propose_membership_inner(changes))
    }

    fn propose_membership_inner(&mut self, changes: &[Change]) -> Result<()> {
        self.proposable()?;
        if changes.is_empty() || changes.len() > MAX_CHANGES {
            return Err(GroupError::Invalid(format!(
                "membership change of {} steps",
                changes.len()
            )));
        }
        let payload = encode_changes(changes)?;
        Ok(self
            .raw
            .propose_conf_change(payload, conf_change(changes))?)
    }

    /// Asks the leader (this replica) to hand leadership to `to` (replication.md §9).
    ///
    /// # Errors
    /// [`GroupError::NotLeader`].
    pub fn transfer_leader(&mut self, to: u64) -> Result<()> {
        self.guarded(|group| group.transfer_leader_inner(to))
    }

    fn transfer_leader_inner(&mut self, to: u64) -> Result<()> {
        self.leading()?;
        self.raw.transfer_leader(to);
        Ok(())
    }

    /// The voter a leader should hand its leadership to (PD-310 (b)): the other voter whose log
    /// matches the leader's furthest, so that the transfer completes soonest. `None` when this
    /// replica does not lead or is the only voter.
    #[must_use]
    pub fn transfer_target(&self) -> Option<u64> {
        if !self.is_leader() {
            return None;
        }
        let prs = self.raw.raft.prs();
        self.membership
            .voters
            .iter()
            .filter(|id| **id != self.replica)
            .filter_map(|id| prs.get(*id).map(|pr| (pr.matched, *id)))
            .max()
            .map(|(_, id)| id)
    }

    /// Whether a membership change is in the log but not applied yet (raft-rs proposes one at
    /// a time): until it applies, [`RaftGroup::membership`] still shows the old configuration.
    #[must_use]
    pub fn conf_change_pending(&self) -> bool {
        self.raw.raft.has_pending_conf()
    }

    /// Whether this replica, as leader, is handing its leadership over (raft-rs drops
    /// proposals meanwhile, and aborts the transfer after an election timeout).
    #[must_use]
    pub fn transferring(&self) -> bool {
        self.raw.raft.lead_transferee.is_some()
    }

    /// As leader, the match index of every other replica of the configuration, voters and
    /// learners (replication lag, replication.md §7); empty on a replica that does not lead.
    #[must_use]
    pub fn follower_matches(&self) -> Vec<(u64, u64)> {
        if !self.is_leader() {
            return Vec::new();
        }
        let mut matches: Vec<(u64, u64)> = self
            .raw
            .raft
            .prs()
            .iter()
            .filter(|(id, _)| **id != self.replica)
            .map(|(id, pr)| (*id, pr.matched))
            .collect();
        matches.sort_unstable();
        matches
    }

    /// As leader, whether replica `id` was heard from recently (raft-rs's `recent_active`,
    /// which check-quorum clears at every election timeout of the leader) and its match index:
    /// what a lease transfer looks at before choosing a target (FR-MM-002, PD-521). `None` on a
    /// replica that does not lead or for a replica outside the configuration.
    #[must_use]
    pub fn follower_progress(&self, id: u64) -> Option<(u64, bool)> {
        if !self.is_leader() || id == self.replica {
            return None;
        }
        self.raw
            .raft
            .prs()
            .get(id)
            .map(|pr| (pr.matched, pr.recent_active))
    }

    /// The last index of this replica's log, entries not yet durable included.
    #[must_use]
    pub fn last_index(&self) -> u64 {
        self.raw.raft.raft_log.last_index()
    }

    /// Whether [`RaftGroup::ready`] has work.
    #[must_use]
    pub fn has_ready(&self) -> bool {
        // A requested purge is not work of its own: it rides with the group's next batch.
        !self.removed && !self.broken && (self.commit_dirty || self.raw.has_ready())
    }

    /// The highest index this replica may purge (replication.md §2 "Purge",
    /// [`truncation_index`]): `durable` is the highest index whose effects are applied and
    /// flushed to SSTs here; as leader, followers within `retention` entries keep theirs.
    #[must_use]
    pub fn truncation_index(&self, durable: u64, retention: u64) -> u64 {
        let followers: Vec<u64> = if self.is_leader() {
            self.raw
                .raft
                .prs()
                .iter()
                .filter(|(id, _)| **id != self.replica)
                .map(|(_, pr)| pr.matched)
                .collect()
        } else {
            Vec::new()
        };
        truncation_index(durable, followers, retention)
    }

    /// Asks for the entries up to `up_to` to be purged with the group's next batch (nothing
    /// happens if they already are). The caller guarantees that their effects are flushed to
    /// SSTs (TC-REP-007); this replica refuses to purge an entry it has not applied.
    ///
    /// # Errors
    /// [`GroupError::Invalid`] for an index above the applied one (nothing is asked).
    pub fn request_purge(&mut self, up_to: u64) -> Result<()> {
        let applied = self.raw.raft.raft_log.applied;
        if up_to > applied {
            return Err(GroupError::Invalid(format!(
                "purge up to {up_to} above the applied index {applied}"
            )));
        }
        if up_to >= lock(&self.raw.store().log).first_index(self.group) {
            self.purge_to = self.purge_to.max(up_to);
        }
        Ok(())
    }

    /// Tells the leader what became of the snapshot it sent to replica `to` (the transport
    /// calls this for every message with [`PeerMessage::is_snapshot`]).
    ///
    /// # Errors
    /// [`GroupError::Removed`].
    pub fn report_snapshot(&mut self, to: u64, status: SnapshotStatus) -> Result<()> {
        self.guarded(|group| {
            group.live()?;
            let status = match status {
                SnapshotStatus::Delivered => RaftSnapshotStatus::Finish,
                SnapshotStatus::Failed => RaftSnapshotStatus::Failure,
            };
            group.raw.report_snapshot(to, status);
            Ok(())
        })
    }

    /// As leader, the bytes of entries in flight to each follower that was sent any (module
    /// docs, "Flow control"), by replica id; empty on a replica that does not lead or has no
    /// bound.
    #[must_use]
    pub fn inflight_bytes(&self) -> Vec<(u64, u64)> {
        if !self.is_leader() || self.flight_term != self.term() {
            return Vec::new();
        }
        let prs = self.raw.raft.prs();
        self.flights
            .iter()
            .filter_map(|(id, f)| {
                // Acknowledgements are applied to the account at the next append; count them now.
                let matched = prs.get(*id)?.matched;
                let bytes = f
                    .entries
                    .range(matched.saturating_add(1)..)
                    .map(|(_, b)| b)
                    .sum();
                Some((*id, bytes))
            })
            .collect()
    }

    /// Flow control of the messages raft-rs produced (module docs): an append is cut before
    /// its first new entry that would put more than `max_inflight_bytes` in flight to its
    /// follower ([`Flight::admit`]). Why this is safe: a prefix of an append, even an empty one,
    /// is a valid append (same previous index and term; the follower commits at most up to the
    /// last entry it got, which it checked), and the entries cut are, for raft-rs, a message
    /// the network lost: the
    /// follower rejects the next append that follows them and the leader sends again from the
    /// follower's last index. Nothing is committed differently: the quorum is computed from
    /// acknowledgements, which only come for entries a follower stored.
    fn throttle(&mut self, messages: Vec<Message>) -> Vec<PeerMessage> {
        if self.max_inflight_bytes == 0 || !self.is_leader() {
            self.flights.clear();
            return messages.into_iter().map(PeerMessage).collect();
        }
        if self.flight_term != self.term() {
            // A new term: whatever an earlier leadership sent is the past.
            self.flights.clear();
            self.flight_term = self.term();
        }
        let limit = self.max_inflight_bytes;
        let prs = self.raw.raft.prs();
        let flights = &mut self.flights;
        flights.retain(|id, _| prs.get(*id).is_some());
        messages
            .into_iter()
            .map(|mut m| {
                if m.get_msg_type() == MessageType::MsgAppend && !m.get_entries().is_empty() {
                    let matched = prs.get(m.get_to()).map_or(0, |pr| pr.matched);
                    let flight = flights.entry(m.get_to()).or_default();
                    flight.acknowledged(matched);
                    let keep = flight.admit(matched, m.get_entries(), limit);
                    m.mut_entries().truncate(keep);
                }
                PeerMessage(m)
            })
            .collect()
    }

    fn committed(&mut self, entries: Vec<RaftEntry>, out: &mut Vec<Committed>) -> Result<()> {
        for e in entries {
            let (index, term) = (e.get_index(), e.get_term());
            let payload = to_payload(&e)?;
            // A replica opened without a configuration (a joining node, PD-380) replays a log
            // that must start with the init entry ([`init_group`]). Any other first entry
            // belongs to a group bootstrapped from a static peer list, whose configuration this
            // replica cannot know: replaying it on an empty one would compute wrong quorums.
            if self.membership == Membership::default() && payload.first() != Some(&MEMBERSHIP_TAG)
            {
                self.broken = true;
                return Err(GroupError::Invalid(format!(
                    "group {}: a replica without a configuration (joining) was sent entry \
                     {index}, which is not the cluster's init entry: this group was bootstrapped \
                     from a static peer list and cannot be joined",
                    self.group
                )));
            }
            if payload.is_empty() {
                out.push(Committed::Empty { index, term });
            } else if payload[0] == MEMBERSHIP_TAG {
                let changes = decode_changes(&payload)?;
                let conf = self.raw.apply_conf_change(&conf_change(&changes))?;
                let was_member = self.membership.contains(self.replica);
                self.membership = Membership::from_conf_state(&conf);
                self.removed = was_member && !self.membership.contains(self.replica);
                out.push(Committed::Membership {
                    index,
                    term,
                    membership: self.membership.clone(),
                });
            } else {
                out.push(Committed::Command {
                    index,
                    term,
                    payload,
                });
            }
        }
        Ok(())
    }

    /// First phase of a ready cycle (module docs): adds this group's durable writes to
    /// `batch`. `None` when there is nothing to do. The returned [`Pending`] goes to
    /// [`RaftGroup::advance`] after `batch` was written.
    ///
    /// # Errors
    /// [`GroupError::Removed`]; [`GroupError::Invalid`] for an entry this module cannot
    /// persist or a snapshot (not supported yet); [`GroupError::Raft`].
    pub fn ready(&mut self, batch: &mut LogBatch) -> Result<Option<(Output, Pending)>> {
        self.guarded(|group| group.ready_inner(batch))
    }

    fn ready_inner(&mut self, batch: &mut LogBatch) -> Result<Option<(Output, Pending)>> {
        self.live()?;
        // First in the batch: a snapshot or the entries of this cycle never fall below it.
        let purge_to = std::mem::take(&mut self.purge_to);
        if purge_to != 0 {
            batch.purge(self.group, purge_to);
        }
        if !self.raw.has_ready() {
            if std::mem::take(&mut self.commit_dirty) {
                batch.set_hard_state(self.group, self.hard_state);
            }
            return Ok(None);
        }
        let mut rd = self.raw.ready();
        let snapshot = (!rd.snapshot().is_empty()).then(|| {
            // The log restarts after the snapshot in this very batch; the driver has the state
            // machine install the snapshot before the batch is written (replication.md §6).
            let meta = rd.snapshot().get_metadata();
            batch.install_snapshot(self.group, meta.index, meta.term);
            self.membership = Membership::from_conf_state(meta.get_conf_state());
            SnapshotData {
                index: meta.index,
                term: meta.term,
                membership: Some(self.membership.clone()),
                data: rd.snapshot().get_data().to_vec(),
            }
        });
        let messages = rd.take_messages();
        let mut out = Output {
            messages: self.throttle(messages),
            committed: Vec::new(),
            snapshot,
        };
        for e in rd.entries() {
            batch.append(self.group, e.get_index(), e.get_term(), to_payload(e)?);
        }
        if let Some(hs) = rd.hs() {
            self.hard_state = HardState {
                term: hs.get_term(),
                vote: hs.get_vote(),
                commit: hs.get_commit(),
            };
            self.commit_dirty = true;
        }
        if std::mem::take(&mut self.commit_dirty) {
            batch.set_hard_state(self.group, self.hard_state);
        }
        let committed = rd.take_committed_entries();
        self.committed(committed, &mut out.committed)?;
        Ok(Some((out, Pending(rd))))
    }

    /// Second phase of a ready cycle: the batch of [`RaftGroup::ready`] is durable.
    ///
    /// # Errors
    /// [`GroupError::Invalid`]; [`GroupError::Raft`].
    pub fn advance(&mut self, pending: Pending) -> Result<Output> {
        self.guarded(|group| group.advance_inner(pending))
    }

    fn advance_inner(&mut self, pending: Pending) -> Result<Output> {
        let mut rd = pending.0;
        let mut messages = rd.take_persisted_messages();
        let mut light = self.raw.advance(rd);
        if let Some(commit) = light.commit_index() {
            // Not worth a sync of its own: it rides with the next batch, and an open raises
            // the commit index to the applied index.
            self.hard_state.commit = commit;
            self.commit_dirty = true;
        }
        messages.extend(light.take_messages());
        let mut out = Output {
            messages: self.throttle(messages),
            committed: Vec::new(),
            snapshot: None,
        };
        let committed = light.take_committed_entries();
        self.committed(committed, &mut out.committed)?;
        self.raw.advance_apply();
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr_rep_001_wire_format_round_trips_and_refuses_damage_and_local_messages() {
        let mut m = Message::default();
        m.set_msg_type(MessageType::MsgAppend);
        m.set_to(2);
        m.set_from(1);
        m.set_term(5);
        m.set_log_term(4);
        m.set_index(10);
        m.set_commit(9);
        let change = encode_changes(&[Change::AddLearner(4)]).unwrap();
        m.set_entries(
            vec![
                to_raft_entry(11, 5, vec![1, 0xAA]),
                to_raft_entry(12, 5, change),
            ]
            .into(),
        );
        let message = PeerMessage(m);
        // Persisted nowhere but spoken between versions during a rolling upgrade: a fixture.
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/wire/1/append.bin");
        assert_eq!(message.encode().unwrap(), fixture);
        let back = PeerMessage::decode(fixture).unwrap();
        assert_eq!(back, message);
        assert_eq!(
            back.0.get_entries()[1].get_entry_type(),
            EntryType::EntryConfChangeV2
        );

        for cut in 0..fixture.len() {
            assert!(PeerMessage::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(PeerMessage::decode(&[fixture, &[0][..]].concat()).is_err());
        let with = |at: usize, byte: u8| {
            let mut bytes = fixture.to_vec();
            bytes[at] = byte;
            PeerMessage::decode(&bytes)
        };
        assert!(with(0, 2).is_err(), "unknown version");
        assert!(with(2, 2).is_err(), "reject flag");
        // Proposals, ticks and quorum checks are local to a node; snapshots are not spoken yet.
        for local in [0u8, 1, 2, 7, 10, 11, 12, 13, 15, 16, 19, 255] {
            assert!(with(1, local).is_err(), "type {local}");
        }
        for local in [
            MessageType::MsgPropose,
            MessageType::MsgHup,
            MessageType::MsgSnapshot,
        ] {
            let mut m = Message::default();
            m.set_msg_type(local);
            assert!(PeerMessage(m).encode().is_err(), "{local:?}");
        }
        let mut negative = Message::default();
        negative.set_msg_type(MessageType::MsgRequestVote);
        negative.set_priority(-3);
        negative.set_reject(true);
        negative.set_context(b"transfer".to_vec().into());
        let negative = PeerMessage(negative);
        assert_eq!(
            PeerMessage::decode(&negative.encode().unwrap()).unwrap(),
            negative
        );
    }

    /// PD-670: a replica created empty for a range whose leader has not applied this
    /// replica's earlier removal yet gets heartbeats committing past its (empty) log; raft-rs
    /// would panic on them. They are dropped; a heartbeat within the log still steps.
    #[test]
    fn pd_670_heartbeat_past_the_log_end_is_dropped() {
        let log: SharedLog = std::sync::Arc::new(std::sync::Mutex::new(
            crate::LogStore::open(
                std::sync::Arc::new(rustegon_sim::SimFileSystem::new()),
                std::path::Path::new("/raft-log"),
                crate::LogStoreOptions::default(),
            )
            .unwrap(),
        ));
        let mut group = RaftGroup::open(
            log,
            GroupOptions {
                group: 7,
                replica: 4,
                membership: Membership::default(),
                applied: 0,
                election_ticks: 10,
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                max_inflight_bytes: 0,
            },
        )
        .unwrap();
        let heartbeat = |commit: u64| {
            let mut m = Message::default();
            m.set_msg_type(MessageType::MsgHeartbeat);
            m.set_from(3);
            m.set_to(4);
            m.set_term(5);
            m.set_commit(commit);
            PeerMessage(m)
        };
        group.step(heartbeat(59)).unwrap();
        assert_eq!(group.term(), 0, "dropped before raft-rs saw it");
        group.step(heartbeat(0)).unwrap();
        assert_eq!(group.term(), 5, "a heartbeat within the log steps");
    }

    /// TC-REP-014 accounting: new entries must fit beside what is in flight, except one append
    /// when nothing is; a resend of an entry in flight is free; an entry taken out of an append
    /// was never counted, so its resend is new; acknowledgements free the bytes.
    #[test]
    fn tc_rep_014_flight_admits_within_the_limit_and_counts_each_entry_once() {
        let entry = |index: u64, size: usize| to_raft_entry(index, 1, vec![1; size]);
        let mut f = Flight::default();
        assert_eq!(
            f.admit(0, &[entry(1, 500)], 100),
            1,
            "one entry when nothing is in flight"
        );
        assert_eq!(f.admit(0, &[entry(2, 1)], 100), 0, "over the limit");
        assert_eq!(
            f.admit(0, &[entry(1, 500)], 100),
            1,
            "a resend costs nothing"
        );
        f.acknowledged(1);
        assert_eq!((f.bytes, f.entries.len()), (0, 0));
        assert_eq!(f.admit(1, &[entry(2, 60)], 100), 1);
        assert_eq!(f.admit(1, &[entry(3, 60)], 100), 0, "60 + 60 > 100");
        assert_eq!(
            f.admit(1, &[entry(4, 40)], 100),
            1,
            "60 + 40 fits, past the gap at 3"
        );
        assert_eq!(f.bytes, 100);
        f.acknowledged(2);
        assert_eq!(
            f.admit(2, &[entry(3, 60)], 100),
            1,
            "3 was never counted: 40 + 60"
        );
        assert_eq!(f.admit(2, &[entry(4, 40)], 100), 1, "4 is in flight");
        assert_eq!(f.bytes, 100);
        f.acknowledged(4);
        assert_eq!((f.bytes, f.entries.len()), (0, 0));
        // Several entries (PD-440): resends pass, new ones are cut where the limit is reached.
        assert_eq!(
            f.admit(4, &[entry(5, 30), entry(6, 30), entry(7, 30)], 100),
            3
        );
        f.acknowledged(4);
        assert_eq!(
            f.admit(
                4,
                &[entry(5, 30), entry(6, 30), entry(7, 30), entry(8, 30)],
                100
            ),
            3,
            "5..7 in flight, 8 would make 120"
        );
        assert_eq!(f.bytes, 90);
    }

    #[test]
    fn fr_rep_001_membership_payload_round_trips_and_rejects_damage() {
        let changes = [
            Change::AddVoter(4),
            Change::AddLearner(u64::MAX),
            Change::Remove(1),
        ];
        let payload = encode_changes(&changes).unwrap();
        assert_eq!(payload.len(), 2 + 27);
        assert_eq!(decode_changes(&payload).unwrap(), changes);
        assert_eq!(decode_changes(&encode_changes(&[]).unwrap()).unwrap(), []);
        // Persisted formats (implementation-rules.md §6): fixtures written once, never changed.
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/membership/1/change.bin");
        assert_eq!(
            decode_changes(fixture).unwrap(),
            [Change::AddVoter(4), Change::Remove(3)]
        );
        let joint = Membership {
            voters: vec![1, 2, 4],
            learners: vec![5],
            voters_outgoing: vec![1, 2, 3],
            learners_next: vec![3],
            auto_leave: true,
        };
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/membership/1/value.bin");
        assert_eq!(joint.encode(), fixture);
        assert_eq!(Membership::decode(fixture).unwrap(), joint);
        for cut in 0..fixture.len() {
            assert!(Membership::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(Membership::decode(&[fixture, &[0][..]].concat()).is_err());
        for bad in [
            &payload[..payload.len() - 1],
            &[0x01, 0][..],
            &[MEMBERSHIP_TAG][..],
            &[MEMBERSHIP_TAG, 1, 9, 0, 0, 0, 0, 0, 0, 0, 1][..],
        ] {
            assert!(decode_changes(bad).is_err(), "{bad:?}");
        }
    }
}
