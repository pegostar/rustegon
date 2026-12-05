// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Frames of the peer transport (replication.md §2 "Peer transport"; FR-REP-001, ADR-034).
//!
//! Every frame on a peer stream is an **envelope v1** naming the range and the sending and
//! receiving nodes around one body: a Raft message (wire format v1, [`PeerMessage::encode`]), the
//! head of a snapshot ([`SnapshotHead`]) or one chunk of a snapshot's data. A snapshot travels as
//! its head followed by chunks of at most [`SNAPSHOT_CHUNK_LEN`] bytes, so no frame grows with
//! the range. All formats are spoken between versions during a rolling upgrade: they change only
//! per implementation-rules.md §6 (fixtures
//! `tests/fixtures/formats/{envelope,snapshot_head,clock_probe}/1/`).
//! Wire format v1 of a Raft message is unchanged (additive change). The clock ping and pong of
//! the offset monitor (frame kinds 4 and 5, body [`ClockProbe`]) were added to envelope v1
//! before any cluster release (PD-410): a build without them refuses them as an unknown kind
//! and closes the connection, so such a build and this one do not form a cluster. Every decoder refuses
//! unknown versions and kinds, truncation and trailing bytes and never panics; nothing here uses
//! the `protobuf` decoder (DEC-023).
//!
//! The envelope's node ids are what the transport checks against the identity the peer proved
//! with its certificate; the ids inside the body must agree with them ([`check_ids`]).

use raft::eraftpb::{Message, MessageType, Snapshot};

use crate::group::{GroupError, Membership, PeerMessage, Result};

/// Format version of the envelope.
pub const ENVELOPE_VERSION: u8 = 1;

/// Length of an envelope header: `version u8 ‖ kind u8 ‖ range_id u64 ‖ from_node u64 ‖
/// to_node u64 ‖ body_len u32`.
pub const ENVELOPE_HEADER_LEN: usize = 30;

/// Largest body of a frame: 65 MiB. An append carries one entry whole, or several whose
/// payloads total at most 1 MiB (raft-rs `max_size_per_msg`), and a log record body is at most
/// 64 MiB (replication.md §2); the extra MiB covers the fixed fields.
pub const MAX_FRAME_BODY: u32 = 65 << 20;

/// Size of a snapshot data chunk: 1 MiB, small enough to interleave with the rate limiter and to
/// keep a frame's memory bounded, large enough to keep the per-frame overhead negligible.
pub const SNAPSHOT_CHUNK_LEN: usize = 1 << 20;

/// Format version of a [`SnapshotHead`].
pub const SNAPSHOT_HEAD_VERSION: u8 = 1;

/// What a frame's body holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// A Raft message in wire format v1.
    Message,
    /// The head of a snapshot message ([`SnapshotHead`]); its data follows in chunks.
    SnapshotHead,
    /// The next bytes of the snapshot whose head came last on this stream.
    SnapshotChunk,
    /// A clock probe of the offset monitor ([`ClockProbe`], `peer_wall_ns` = 0); range 0.
    ClockPing,
    /// The answer to a [`FrameKind::ClockPing`]: the probe echoed with the answering node's
    /// physical clock; range 0.
    ClockPong,
}

impl FrameKind {
    fn code(self) -> u8 {
        match self {
            Self::Message => 1,
            Self::SnapshotHead => 2,
            Self::SnapshotChunk => 3,
            Self::ClockPing => 4,
            Self::ClockPong => 5,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Message,
            2 => Self::SnapshotHead,
            3 => Self::SnapshotChunk,
            4 => Self::ClockPing,
            5 => Self::ClockPong,
            _ => return None,
        })
    }
}

/// Format version of a [`ClockProbe`].
pub const CLOCK_PROBE_VERSION: u8 = 1;
/// Length of an encoded [`ClockProbe`].
pub const CLOCK_PROBE_LEN: usize = 25;

/// The body of a clock ping and of its pong (consistency.md §6, transaction-management.md §1;
/// PD-410). **Clock probe v1**, big endian: `version u8 (= 1) ‖ origin_monotonic_ns u64 ‖
/// origin_wall_ns u64 ‖ peer_wall_ns u64`. The pinging node fills the first two from its own
/// clocks; the answering node echoes them and adds its physical clock (nanoseconds since the
/// Unix epoch) read when the ping arrived. The pinging node keeps no state: the echo tells it
/// when it sent the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockProbe {
    /// The pinging node's monotonic clock when it sent the probe, in nanoseconds.
    pub origin_monotonic_ns: u64,
    /// The pinging node's physical clock when it sent the probe, in nanoseconds since the epoch.
    pub origin_wall_ns: u64,
    /// The answering node's physical clock when the ping arrived; 0 in a ping.
    pub peer_wall_ns: u64,
}

impl ClockProbe {
    /// Encodes the probe (type docs).
    #[must_use]
    pub fn encode(&self) -> [u8; CLOCK_PROBE_LEN] {
        let mut out = [0u8; CLOCK_PROBE_LEN];
        out[0] = CLOCK_PROBE_VERSION;
        out[1..9].copy_from_slice(&self.origin_monotonic_ns.to_be_bytes());
        out[9..17].copy_from_slice(&self.origin_wall_ns.to_be_bytes());
        out[17..25].copy_from_slice(&self.peer_wall_ns.to_be_bytes());
        out
    }

    /// Decodes a probe received from a peer.
    ///
    /// # Errors
    /// [`GroupError::Invalid`] for another version or length (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Ok(bytes) = <&[u8; CLOCK_PROBE_LEN]>::try_from(bytes) else {
            return Err(bad("clock probe length"));
        };
        if bytes[0] != CLOCK_PROBE_VERSION {
            return Err(bad("clock probe version"));
        }
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[at..at + 8]);
            u64::from_be_bytes(b)
        };
        Ok(Self {
            origin_monotonic_ns: u64_at(1),
            origin_wall_ns: u64_at(9),
            peer_wall_ns: u64_at(17),
        })
    }
}

/// The fixed part of a frame (module docs), all integers big endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    /// What the body holds.
    pub kind: FrameKind,
    /// The range (= Raft group) the body belongs to.
    pub range_id: u64,
    /// The sending node.
    pub from_node: u64,
    /// The receiving node.
    pub to_node: u64,
    /// Length of the body that follows, at most [`MAX_FRAME_BODY`].
    pub body_len: u32,
}

fn bad(what: &str) -> GroupError {
    GroupError::Invalid(format!("peer frame: {what}"))
}

impl Envelope {
    /// Encodes the header.
    #[must_use]
    pub fn encode(&self) -> [u8; ENVELOPE_HEADER_LEN] {
        let mut out = [0u8; ENVELOPE_HEADER_LEN];
        out[0] = ENVELOPE_VERSION;
        out[1] = self.kind.code();
        out[2..10].copy_from_slice(&self.range_id.to_be_bytes());
        out[10..18].copy_from_slice(&self.from_node.to_be_bytes());
        out[18..26].copy_from_slice(&self.to_node.to_be_bytes());
        out[26..30].copy_from_slice(&self.body_len.to_be_bytes());
        out
    }

    /// Decodes a header read off a peer stream.
    ///
    /// # Errors
    /// [`GroupError::Invalid`] for another version, an unknown kind or a body longer than
    /// [`MAX_FRAME_BODY`] (never panics).
    pub fn decode(bytes: &[u8; ENVELOPE_HEADER_LEN]) -> Result<Self> {
        if bytes[0] != ENVELOPE_VERSION {
            return Err(bad("envelope version"));
        }
        let kind = FrameKind::from_code(bytes[1]).ok_or_else(|| bad("frame kind"))?;
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[at..at + 8]);
            u64::from_be_bytes(b)
        };
        let body_len = u32::from_be_bytes([bytes[26], bytes[27], bytes[28], bytes[29]]);
        if body_len > MAX_FRAME_BODY {
            return Err(bad("frame body too long"));
        }
        Ok(Self {
            kind,
            range_id: u64_at(2),
            from_node: u64_at(10),
            to_node: u64_at(18),
            body_len,
        })
    }

    /// Header followed by `body`, ready to write.
    ///
    /// # Errors
    /// [`GroupError::Invalid`] for a body longer than [`MAX_FRAME_BODY`].
    pub fn frame(
        kind: FrameKind,
        range_id: u64,
        from_node: u64,
        to_node: u64,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|len| *len <= MAX_FRAME_BODY)
            .ok_or_else(|| bad("frame body too long"))?;
        let header = Self {
            kind,
            range_id,
            from_node,
            to_node,
            body_len,
        };
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + body.len());
        out.extend(header.encode());
        out.extend(body);
        Ok(out)
    }
}

/// Checks that the replica ids a body names are the envelope's node ids. Until placement
/// assigns replica ids (M6) a node's replica id in a group is its node id, so a peer can only
/// speak for itself and only to this node.
///
/// # Errors
/// [`GroupError::Invalid`] when they differ.
pub fn check_ids(envelope: &Envelope, from: u64, to: u64) -> Result<()> {
    if from != envelope.from_node || to != envelope.to_node {
        return Err(bad("replica ids differ from the envelope"));
    }
    Ok(())
}

/// The head of a snapshot message: the Raft fields and the snapshot metadata, without the data.
///
/// **Snapshot head v1**, big endian: `version u8 (= 1) ‖ to u64 ‖ from u64 ‖ term u64 ‖
/// index u64 ‖ snapshot_term u64 ‖ membership_len u32 ‖ membership value v1 ‖ data_len u64`
/// (`membership value v1`: replication.md §2). raft-rs sets no other field on a snapshot message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHead {
    /// Receiving replica.
    pub to: u64,
    /// Sending replica.
    pub from: u64,
    /// Term of the message.
    pub term: u64,
    /// Index of the last entry the snapshot covers.
    pub index: u64,
    /// Term of that entry.
    pub snapshot_term: u64,
    /// Configuration at `index`.
    pub membership: Membership,
    /// Length of the snapshot data that follows in chunks.
    pub data_len: u64,
}

impl SnapshotHead {
    /// Encodes the head (type docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let membership = self.membership.encode();
        let mut out = vec![SNAPSHOT_HEAD_VERSION];
        for field in [
            self.to,
            self.from,
            self.term,
            self.index,
            self.snapshot_term,
        ] {
            out.extend(field.to_be_bytes());
        }
        // A configuration of a handful of replicas: far below 4 GiB.
        out.extend(
            u32::try_from(membership.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend(membership);
        out.extend(self.data_len.to_be_bytes());
        out
    }

    /// Decodes a head received from a peer.
    ///
    /// # Errors
    /// [`GroupError::Invalid`] (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = || bad("snapshot head");
        let (&SNAPSHOT_HEAD_VERSION, mut rest) = bytes.split_first().ok_or_else(bad)? else {
            return Err(bad());
        };
        let mut u64s = [0u64; 5];
        for field in &mut u64s {
            let (head, tail) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
            *field = u64::from_be_bytes(*head);
            rest = tail;
        }
        let (len, tail) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
        let (membership, tail) = tail
            .split_at_checked(u32::from_be_bytes(*len) as usize)
            .ok_or_else(bad)?;
        let membership = Membership::decode(membership)?;
        let Ok(data_len) = <[u8; 8]>::try_from(tail) else {
            return Err(bad());
        };
        let [to, from, term, index, snapshot_term] = u64s;
        Ok(Self {
            to,
            from,
            term,
            index,
            snapshot_term,
            membership,
            data_len: u64::from_be_bytes(data_len),
        })
    }
}

impl PeerMessage {
    /// The head and data of a snapshot message; `None` for any other message.
    #[must_use]
    pub fn snapshot_parts(&self) -> Option<(SnapshotHead, &[u8])> {
        if !self.is_snapshot() {
            return None;
        }
        let snapshot = self.0.get_snapshot();
        let meta = snapshot.get_metadata();
        let data = snapshot.get_data();
        Some((
            SnapshotHead {
                to: self.0.get_to(),
                from: self.0.get_from(),
                term: self.0.get_term(),
                index: meta.get_index(),
                snapshot_term: meta.get_term(),
                membership: Membership::from_conf_state(meta.get_conf_state()),
                data_len: data.len() as u64,
            },
            data,
        ))
    }

    /// The snapshot message of `head` with `data` (inverse of [`PeerMessage::snapshot_parts`]).
    ///
    /// # Errors
    /// [`GroupError::Invalid`] when `data` is not `head.data_len` bytes long or the snapshot
    /// index is 0 (raft-rs aborts on an empty snapshot).
    pub fn from_snapshot(head: &SnapshotHead, data: Vec<u8>) -> Result<Self> {
        if data.len() as u64 != head.data_len || head.index == 0 {
            return Err(bad("snapshot data"));
        }
        let mut snapshot = Snapshot::default();
        let meta = snapshot.mut_metadata();
        meta.set_index(head.index);
        meta.set_term(head.snapshot_term);
        meta.set_conf_state(head.membership.to_conf_state());
        snapshot.set_data(data.into());
        let mut m = Message::default();
        m.set_msg_type(MessageType::MsgSnapshot);
        m.set_to(head.to);
        m.set_from(head.from);
        m.set_term(head.term);
        m.set_snapshot(snapshot);
        Ok(Self(m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head() -> SnapshotHead {
        SnapshotHead {
            to: 3,
            from: 1,
            term: 7,
            index: 42,
            snapshot_term: 6,
            membership: Membership {
                voters: vec![1, 2, 3],
                learners: vec![4],
                ..Membership::default()
            },
            data_len: 5,
        }
    }

    #[test]
    fn fr_rep_001_envelope_round_trips_and_refuses_damage() {
        let envelope = Envelope {
            kind: FrameKind::SnapshotChunk,
            range_id: 9,
            from_node: 1,
            to_node: 2,
            body_len: 3,
        };
        // Spoken between versions during a rolling upgrade: a fixture.
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/envelope/1/header.bin");
        assert_eq!(envelope.encode(), fixture);
        let header: [u8; ENVELOPE_HEADER_LEN] = fixture.try_into().unwrap();
        assert_eq!(Envelope::decode(&header).unwrap(), envelope);
        let with = |at: usize, byte: u8| {
            let mut bytes = header;
            bytes[at] = byte;
            Envelope::decode(&bytes)
        };
        assert!(with(0, 2).is_err(), "unknown version");
        for kind in [0u8, 6, 255] {
            assert!(with(1, kind).is_err(), "kind {kind}");
        }
        assert!(with(26, 0xFF).is_err(), "body longer than the limit");
        let frame = Envelope::frame(FrameKind::Message, 9, 1, 2, b"abc").unwrap();
        assert_eq!(frame.len(), ENVELOPE_HEADER_LEN + 3);
        let max = MAX_FRAME_BODY as usize;
        assert!(Envelope::frame(FrameKind::Message, 9, 1, 2, &vec![0; max + 1]).is_err());
        assert!(check_ids(&envelope, 1, 2).is_ok());
        assert!(
            check_ids(&envelope, 3, 2).is_err(),
            "speaks for another node"
        );
        assert!(check_ids(&envelope, 1, 3).is_err(), "for another node");
    }

    /// PD-410 (TC-TXN-009): the clock probe body of the offset monitor, v1 fixture.
    #[test]
    fn tc_txn_009_clock_probe_round_trips_and_refuses_damage() {
        let probe = ClockProbe {
            origin_monotonic_ns: 5_000_000_000,
            origin_wall_ns: 1_764_000_000_000_000_000,
            peer_wall_ns: 1_764_000_000_250_000_000,
        };
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/clock_probe/1/probe.bin");
        assert_eq!(probe.encode(), fixture);
        assert_eq!(ClockProbe::decode(fixture).unwrap(), probe);
        for cut in 0..fixture.len() {
            assert!(ClockProbe::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(ClockProbe::decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(ClockProbe::decode(&other).is_err(), "unknown version");
        for kind in [FrameKind::ClockPing, FrameKind::ClockPong] {
            let frame = Envelope::frame(kind, 0, 1, 2, fixture).unwrap();
            let header: [u8; ENVELOPE_HEADER_LEN] =
                frame[..ENVELOPE_HEADER_LEN].try_into().unwrap();
            assert_eq!(Envelope::decode(&header).unwrap().kind, kind);
        }
    }

    #[test]
    fn fr_rep_001_snapshot_head_round_trips_and_refuses_damage() {
        let head = head();
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/snapshot_head/1/head.bin");
        assert_eq!(head.encode(), fixture);
        assert_eq!(SnapshotHead::decode(fixture).unwrap(), head);
        for cut in 0..fixture.len() {
            assert!(SnapshotHead::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(SnapshotHead::decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(SnapshotHead::decode(&other).is_err(), "unknown version");

        let message = PeerMessage::from_snapshot(&head, b"12345".to_vec()).unwrap();
        assert!(message.is_snapshot());
        assert!(
            message.encode().is_err(),
            "a snapshot never travels as wire v1"
        );
        let (back, data) = message.snapshot_parts().unwrap();
        assert_eq!((back, data), (head.clone(), &b"12345"[..]));
        assert!(PeerMessage::from_snapshot(&head, b"1234".to_vec()).is_err());
        let empty = SnapshotHead { index: 0, ..head };
        assert!(PeerMessage::from_snapshot(&empty, b"12345".to_vec()).is_err());
        let mut m = Message::default();
        m.set_msg_type(MessageType::MsgAppend);
        assert!(PeerMessage(m).snapshot_parts().is_none());
    }
}
