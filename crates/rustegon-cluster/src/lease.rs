// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range leases (replication.md §4 "Expiration leases through the range's log", "Epoch
//! leases"; ADR-026, ADR-045, FR-CON-001, FR-REP-004, PD-360, PD-634).
//!
//! A lease names the one replica that serves a range's reads and evaluates its writes from
//! `start` on, until a bound its [`LeaseTerm`] gives: a fixed `expiration` (v1, expiration
//! lease) or the expiration of the holder's liveness record while it holds `epoch` (v2, epoch
//! lease; [`crate::liveness`]). It is replicated as an ordinary command whose batch is the
//! single put of the lease value ([`Lease::command`]), so it is applied in log order with the
//! writes and persisted in one engine batch with the applied state; a replica recognises it
//! among the commands it applies ([`Lease::in_command`]). The rules that make it safe (who
//! proposes which lease when, and when a holder may use it) are in
//! [`crate::raft_replica::RaftStore`].
//!
//! **Lease value v1** (persisted and replicated: changes only per implementation-rules.md §6;
//! fixture `tests/fixtures/formats/lease/1/lease.bin`), big endian, 41 bytes: `version u8 (= 1)
//! ‖ holder u64 ‖ sequence u64 ‖ start (wall u64 ‖ logical u32) ‖ expiration (wall u64 ‖ logical
//! u32)`, at the meta slot of the range-id-local key `0x01 'r' range_id 'l'`.
//!
//! **Lease value v2** (ADR-045; fixture `tests/fixtures/formats/lease/2/lease.bin`), same key,
//! big endian, also 41 bytes: `version u8 (= 2) ‖ holder u64 ‖ sequence u64 ‖ start (wall u64 ‖
//! logical u32) ‖ epoch u64 ‖ reserved u32 (= 0)`. Both versions are decoded; decoders refuse
//! every other shape and never panic.

use std::time::Duration;

use rustegon_mvcc::{
    MvccError, ReplicaCommand, ReplicaError, Timestamp, key::LOCAL_PREFIX, meta_key,
    replica::LOCAL_RANGE_ID_MARKER,
};
use rustegon_sim_api::Clock;
use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};

/// Format version of a persisted expiration lease (v1).
pub const LEASE_FORMAT_VERSION: u8 = 1;
/// Format version of a persisted epoch lease (v2, ADR-045).
pub const EPOCH_LEASE_FORMAT_VERSION: u8 = 2;
/// Range-id-local tag of the lease (data-model.md §3.2).
pub const LEASE_TAG: u8 = b'l';
/// Encoded size of a lease value v1, and of a v2 (the same, so [`Lease::in_command`] tells a
/// lease command by one length).
pub const LEASE_ENCODED_LEN: usize = 1 + 8 + 8 + 2 * Timestamp::ENCODED_LEN;
const _: () = assert!(LEASE_ENCODED_LEN == 1 + 8 + 8 + Timestamp::ENCODED_LEN + 8 + 4);
/// Default lease duration: 3 s, so that a failover (at most the lease, the clock margin and a
/// tick after the crash) stays within FR-REP-004's 4.5 s target (replication.md §4
/// "Failover time", PD-363, DEC-034).
pub const DEFAULT_LEASE_DURATION: Duration = Duration::from_secs(3);
/// Default bound on the offset between two nodes' clocks: 500 ms (consistency.md §6).
pub const DEFAULT_MAX_CLOCK_OFFSET: Duration = Duration::from_millis(500);

/// A range lease (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// The replica that holds the lease.
    pub holder: u64,
    /// Counts the changes of holder; an extension keeps it.
    pub sequence: u64,
    /// First timestamp the holder serves: the low-water mark of its timestamp cache.
    pub start: Timestamp,
    /// Until when the holder serves.
    pub term: LeaseTerm,
}

/// What bounds a lease (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseTerm {
    /// v1: the first timestamp the holder no longer serves (range 1, and every range of a
    /// store without liveness).
    Expiration(Timestamp),
    /// v2: the holder serves while it holds this liveness epoch, up to its record's
    /// expiration (ADR-045).
    Epoch(u64),
}

impl Lease {
    /// The expiration of a v1 lease; `None` for an epoch lease.
    #[must_use]
    pub fn expiration(&self) -> Option<Timestamp> {
        match self.term {
            LeaseTerm::Expiration(ts) => Some(ts),
            LeaseTerm::Epoch(_) => None,
        }
    }

    /// The liveness epoch of a v2 lease; `None` for an expiration lease.
    #[must_use]
    pub fn epoch(&self) -> Option<u64> {
        match self.term {
            LeaseTerm::Epoch(e) => Some(e),
            LeaseTerm::Expiration(_) => None,
        }
    }
}

/// How a store runs its leases ([`crate::raft_replica::RaftStore::with_leases`]).
#[derive(Clone)]
pub struct LeaseOptions {
    /// The node's physical clock: another holder's lease is taken over only once this clock
    /// (and the HLC) passed its expiration.
    pub clock: std::sync::Arc<dyn Clock>,
    /// How long a lease or an extension lasts (`raft.lease_duration_ms`).
    pub duration: Duration,
    /// The assumed bound on the offset between two nodes' clocks
    /// (`cluster.max_clock_offset_ms`): a holder stops this long before its expiration.
    pub max_clock_offset: Duration,
}

impl std::fmt::Debug for LeaseOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseOptions")
            .field("duration", &self.duration)
            .field("max_clock_offset", &self.max_clock_offset)
            .finish_non_exhaustive()
    }
}

impl LeaseOptions {
    /// Whether the durations fit together: the holder extends at half the duration, which must
    /// leave it well clear of the margin (`duration >= 4 × max_clock_offset`, and not zero).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.duration.is_zero() && self.duration >= self.max_clock_offset.saturating_mul(4)
    }
}

fn corrupt() -> ReplicaError {
    MvccError::Corruption("range lease".into()).into()
}

/// The engine key of a range's lease: the meta slot of `0x01 'r' range_id 'l'`.
#[must_use]
pub fn lease_key(range_id: u64) -> Vec<u8> {
    let mut key = vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER];
    key.extend(range_id.to_be_bytes());
    key.push(LEASE_TAG);
    meta_key(&key)
}

impl Lease {
    /// Encodes the lease (module docs): v1 for an expiration lease, v2 for an epoch lease.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LEASE_ENCODED_LEN);
        out.push(match self.term {
            LeaseTerm::Expiration(_) => LEASE_FORMAT_VERSION,
            LeaseTerm::Epoch(_) => EPOCH_LEASE_FORMAT_VERSION,
        });
        out.extend(self.holder.to_be_bytes());
        out.extend(self.sequence.to_be_bytes());
        out.extend(self.start.to_be_bytes());
        match self.term {
            LeaseTerm::Expiration(expiration) => out.extend(expiration.to_be_bytes()),
            LeaseTerm::Epoch(epoch) => {
                out.extend(epoch.to_be_bytes());
                out.extend(0u32.to_be_bytes());
            }
        }
        out
    }

    /// Decodes a v1 or a v2 lease.
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for anything but a well-formed v1 or v2 lease (never panics):
    /// v1 with `start >= expiration`, v2 with epoch 0 or a reserved field other than 0.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReplicaError> {
        let (&version, rest) = bytes.split_first().ok_or_else(corrupt)?;
        let (holder, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let (sequence, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let (start, rest) = rest
            .split_first_chunk::<{ Timestamp::ENCODED_LEN }>()
            .ok_or_else(corrupt)?;
        let start = Timestamp::from_be_bytes(*start);
        let term = match version {
            LEASE_FORMAT_VERSION => {
                let expiration: [u8; Timestamp::ENCODED_LEN] =
                    rest.try_into().map_err(|_| corrupt())?;
                let expiration = Timestamp::from_be_bytes(expiration);
                if start >= expiration {
                    return Err(corrupt());
                }
                LeaseTerm::Expiration(expiration)
            }
            EPOCH_LEASE_FORMAT_VERSION => {
                let (epoch, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
                let reserved: [u8; 4] = rest.try_into().map_err(|_| corrupt())?;
                let epoch = u64::from_be_bytes(*epoch);
                if epoch == 0 || reserved != [0; 4] {
                    return Err(corrupt());
                }
                LeaseTerm::Epoch(epoch)
            }
            _ => return Err(corrupt()),
        };
        let lease = Self {
            holder: u64::from_be_bytes(*holder),
            sequence: u64::from_be_bytes(*sequence),
            start,
            term,
        };
        if lease.holder == 0 || lease.sequence == 0 {
            return Err(corrupt());
        }
        Ok(lease)
    }

    /// The command that puts this lease in force for `range_id`, proposed at `ts`.
    #[must_use]
    pub fn command(&self, range_id: u64, ts: Timestamp) -> ReplicaCommand {
        let mut batch = WriteBatch::new();
        batch.put(&lease_key(range_id), self.encode());
        ReplicaCommand::new(ts, batch)
    }

    /// The lease `payload` (an encoded command of `range_id`) puts in force, if it is a lease
    /// command. Called for every applied command: a lease command has one fixed length, so
    /// anything else is told apart without decoding it.
    #[must_use]
    pub fn in_command(range_id: u64, payload: &[u8]) -> Option<Self> {
        // Command format v1 (replication.md §2): version, ts, op count, then the one put as
        // tag ‖ key ‖ value, key and value each behind a u32 length.
        const HEADER: usize = 1 + Timestamp::ENCODED_LEN + 4;
        let key = lease_key(range_id);
        if payload.len() != HEADER + 1 + 4 + key.len() + 4 + LEASE_ENCODED_LEN {
            return None;
        }
        let command = ReplicaCommand::decode(payload).ok()?;
        match command.batch.ops() {
            [BatchOp::Put(k, value)] if *k == key => Self::decode(value).ok(),
            _ => None,
        }
    }
}

/// The lease in force for `range_id` as the engine holds it; `None` when the range never had
/// one.
///
/// # Errors
/// Storage errors; [`MvccError::Corruption`] for an undecodable value.
pub fn read_lease(engine: &LsmEngine, range_id: u64) -> Result<Option<Lease>, ReplicaError> {
    engine
        .get(&lease_key(range_id), None)
        .map_err(MvccError::from)?
        .map(|bytes| Lease::decode(&bytes))
        .transpose()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn lease() -> Lease {
        Lease {
            holder: 2,
            sequence: 7,
            start: Timestamp::new(1_000_000_000, 3),
            term: LeaseTerm::Expiration(Timestamp::new(10_000_000_000, 0)),
        }
    }

    fn epoch_lease() -> Lease {
        Lease {
            term: LeaseTerm::Epoch(5),
            ..lease()
        }
    }

    #[test]
    fn fr_rep_004_lease_v1_round_trips_and_refuses_damage() {
        let lease = lease();
        // Persisted and replicated: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/lease/1/lease.bin");
        assert_eq!(lease.encode(), fixture);
        assert_eq!(fixture.len(), LEASE_ENCODED_LEN);
        assert_eq!(Lease::decode(fixture).unwrap(), lease);
        for cut in 0..fixture.len() {
            assert!(Lease::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(Lease::decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 3;
        assert!(Lease::decode(&other).is_err(), "unknown version");
        for bad in [
            Lease { holder: 0, ..lease },
            Lease {
                sequence: 0,
                ..lease
            },
            Lease {
                term: LeaseTerm::Expiration(lease.start),
                ..lease
            },
        ] {
            assert!(Lease::decode(&bad.encode()).is_err(), "{bad:?}");
        }
    }

    /// ADR-045: the epoch lease v2 round trips against its fixture, v1 still decodes beside
    /// it, and every damage is refused.
    #[test]
    fn fr_rep_004_lease_v2_round_trips_and_refuses_damage() {
        let lease = epoch_lease();
        // Persisted and replicated: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/lease/2/lease.bin");
        assert_eq!(lease.encode(), fixture);
        assert_eq!(fixture.len(), LEASE_ENCODED_LEN);
        assert_eq!(fixture[0], EPOCH_LEASE_FORMAT_VERSION);
        assert_eq!(Lease::decode(fixture).unwrap(), lease);
        assert_eq!((lease.epoch(), lease.expiration()), (Some(5), None));
        for cut in 0..fixture.len() {
            assert!(Lease::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(Lease::decode(&[fixture, &[0][..]].concat()).is_err());
        for at in 37..41 {
            let mut reserved = fixture.to_vec();
            reserved[at] = 1;
            assert!(Lease::decode(&reserved).is_err(), "reserved byte {at}");
        }
        for bad in [
            Lease { holder: 0, ..lease },
            Lease {
                sequence: 0,
                ..lease
            },
            Lease {
                term: LeaseTerm::Epoch(0),
                ..lease
            },
        ] {
            assert!(Lease::decode(&bad.encode()).is_err(), "{bad:?}");
        }
        // v1 is still decoded (a range converts at its next extension, ADR-045 "Upgrade").
        let v1: &[u8] = include_bytes!("../tests/fixtures/formats/lease/1/lease.bin");
        let v1 = Lease::decode(v1).unwrap();
        assert_eq!(v1.expiration(), Some(Timestamp::new(10_000_000_000, 0)));
        // The same command length: a v2 lease command is recognised as one.
        let payload = lease.command(7, Timestamp::new(5, 0)).encode().unwrap();
        assert_eq!(Lease::in_command(7, &payload), Some(lease));
    }

    #[test]
    fn fr_rep_004_lease_command_is_recognised_and_nothing_else_is() {
        let lease = lease();
        let payload = lease.command(7, Timestamp::new(5, 0)).encode().unwrap();
        assert_eq!(Lease::in_command(7, &payload), Some(lease));
        // Another range's lease key, a user key of the same length, a damaged value.
        assert_eq!(Lease::in_command(8, &payload), None);
        let mut batch = WriteBatch::new();
        let mut user = lease_key(7);
        user[0] = 0x03;
        batch.put(&user, lease.encode());
        let other = ReplicaCommand::new(Timestamp::new(5, 0), batch)
            .encode()
            .unwrap();
        assert_eq!(other.len(), payload.len());
        assert_eq!(Lease::in_command(7, &other), None);
        let mut damaged = payload.clone();
        *damaged.last_mut().unwrap() ^= 0xFF;
        damaged.truncate(payload.len() - 1);
        assert_eq!(Lease::in_command(7, &damaged), None);
        assert_eq!(Lease::in_command(7, &[]), None);
    }

    #[test]
    fn fr_rep_004_lease_options_need_room_for_the_clock_margin() {
        let options = |duration, offset| LeaseOptions {
            clock: std::sync::Arc::new(rustegon_sim_api::SystemClock::new()),
            duration: Duration::from_millis(duration),
            max_clock_offset: Duration::from_millis(offset),
        };
        assert!(options(9000, 500).is_valid());
        assert!(options(2000, 500).is_valid());
        assert!(!options(1999, 500).is_valid());
        assert!(!options(0, 0).is_valid());
        assert!(options(1, 0).is_valid());
    }
}
