// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Store capacity records (PD-746, PD-749; distributed-architecture.md §5): how many leases and
//! replicas each node holds, published by the node itself in the system keyspace so that every
//! node's allocator sees cluster-wide counts (a node's own view only shows the leases of the
//! ranges it holds a replica of). Stands in for the "store capacity" of gossip
//! (distributed-architecture.md §2), which is not built.
//!
//! **Format v1** (`0x02 'q' node_id(u64 BE)` → record, fixture
//! `tests/fixtures/formats/capacity/1/record.bin`), big endian, 25 bytes: `version u8 (= 1) ‖
//! node_id u64 ‖ leases u32 ‖ replicas u32 ‖ written_at u64` (the writer's wall clock in
//! nanoseconds, for operators only). Decoding refuses another version, truncation and trailing
//! bytes (`RGN-5002`).
//!
//! The counts only steer rebalancing: a stale record (a node down, a write lost while range 1
//! fails over) makes a move less useful, never unsafe; every move keeps its own safety rules
//! (`allocator`, `raft_replica` `replicas`).

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::keyspace::NS_SYSTEM;

/// Format version of a persisted capacity record.
pub const CAPACITY_FORMAT_VERSION: u8 = 1;
/// System sub-namespace byte of the capacity records (`0x02 'q'`, database-engine.md §2.5).
pub const CAPACITY_SUBSPACE: u8 = b'q';
/// `0x02 'q'`: every capacity record starts with it.
pub const CAPACITY_PREFIX: [u8; 2] = [NS_SYSTEM, CAPACITY_SUBSPACE];
/// Encoded size of a capacity record v1.
pub const CAPACITY_ENCODED_LEN: usize = 1 + 8 + 4 + 4 + 8;

/// The system key of node `node_id`'s record: `0x02 'q' node_id(u64 BE)`.
#[must_use]
pub fn capacity_key(node_id: u64) -> Vec<u8> {
    let mut key = CAPACITY_PREFIX.to_vec();
    key.extend(node_id.to_be_bytes());
    key
}

/// One node's published counts (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapacityRecord {
    /// The node.
    pub node_id: u64,
    /// Leases it held and served when it wrote the record.
    pub leases: u32,
    /// Replicas it held.
    pub replicas: u32,
    /// The writer's wall clock, nanoseconds since the Unix epoch.
    pub written_at: u64,
}

fn corrupt() -> Error {
    Error::new(ErrorCode::StorageCorruption, "undecodable capacity record")
}

impl CapacityRecord {
    /// Encodes the record (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CAPACITY_ENCODED_LEN);
        out.push(CAPACITY_FORMAT_VERSION);
        out.extend(self.node_id.to_be_bytes());
        out.extend(self.leases.to_be_bytes());
        out.extend(self.replicas.to_be_bytes());
        out.extend(self.written_at.to_be_bytes());
        out
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = bytes.split_first().ok_or_else(corrupt)?;
        let (node_id, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let (leases, rest) = rest.split_first_chunk::<4>().ok_or_else(corrupt)?;
        let (replicas, rest) = rest.split_first_chunk::<4>().ok_or_else(corrupt)?;
        let (written_at, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        if version != CAPACITY_FORMAT_VERSION || !rest.is_empty() {
            return Err(corrupt());
        }
        Ok(Self {
            node_id: u64::from_be_bytes(*node_id),
            leases: u32::from_be_bytes(*leases),
            replicas: u32::from_be_bytes(*replicas),
            written_at: u64::from_be_bytes(*written_at),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// PD-749: the record v1 round trips against its fixture and every damage is refused.
    #[test]
    fn pd_749_capacity_record_v1_round_trips_and_refuses_damage() {
        let record = CapacityRecord {
            node_id: 3,
            leases: 4,
            replicas: 9,
            written_at: 1_700_000_009 * 1_000_000_000,
        };
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/capacity/1/record.bin");
        assert_eq!(record.encode(), fixture);
        assert_eq!(fixture.len(), CAPACITY_ENCODED_LEN);
        assert_eq!(CapacityRecord::decode(fixture).unwrap(), record);
        for cut in 0..fixture.len() {
            let err = CapacityRecord::decode(&fixture[..cut]).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "cut {cut}");
        }
        assert!(CapacityRecord::decode(&[fixture, &[0][..]].concat()).is_err());
        let mut version = fixture.to_vec();
        version[0] = 2;
        assert!(CapacityRecord::decode(&version).is_err(), "unknown version");
        assert_eq!(
            capacity_key(3),
            [&CAPACITY_PREFIX[..], &3u64.to_be_bytes()].concat()
        );
    }
}
