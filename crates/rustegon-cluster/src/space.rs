// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Disk state records, published by the node itself in the system keyspace when they change:
//! whether its volume is below `storage.min_free_space` (NFR-REL-004, ADR-054), so that no node
//! hands it a lease or places a replica on it, and whether its log syncs slowly (ADR-055), so
//! that no node hands it a lease.
//!
//! Records of their own, not fields of the liveness or capacity record: a node of an earlier
//! version refuses a longer record, whereas it ignores a key it does not know.
//!
//! **Format v1** (`0x02 'f' node_id(u64 BE)` for the space, `0x02 'z' node_id(u64 BE)` for the
//! slow disk → record, fixture `tests/fixtures/formats/space/1/record.bin`), 10 bytes:
//! `version u8 (= 1) ‖ node_id u64 BE ‖ set u8 (0 or 1)`. Decoding refuses anything else
//! (`RGN-5002`). No record: not set.
//!
//! The record only steers placement: a stale one makes a move less useful, never unsafe.

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::keyspace::NS_SYSTEM;

/// Format version of a persisted disk state record.
pub const SPACE_FORMAT_VERSION: u8 = 1;

/// What a node says about its disk; the value is the system sub-namespace byte of the records
/// (database-engine.md §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DiskState {
    /// Its volume is below `storage.min_free_space`.
    ShortOfSpace = b'f',
    /// Its log syncs stay above `cluster.slow_disk_ms`.
    Slow = b'z',
}

impl DiskState {
    /// Every key of this state's records starts with it.
    #[must_use]
    pub fn prefix(self) -> [u8; 2] {
        [NS_SYSTEM, self as u8]
    }

    /// The system key of node `node_id`'s record.
    #[must_use]
    pub fn key(self, node_id: u64) -> Vec<u8> {
        let mut key = self.prefix().to_vec();
        key.extend(node_id.to_be_bytes());
        key
    }
}

/// One node's record (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskRecord {
    /// The node.
    pub node_id: u64,
    /// The state holds.
    pub set: bool,
}

impl DiskRecord {
    /// Encodes the record (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![SPACE_FORMAT_VERSION];
        out.extend(self.node_id.to_be_bytes());
        out.push(u8::from(self.set));
        out
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if let [SPACE_FORMAT_VERSION, node_id @ .., set @ (0 | 1)] = bytes
            && let Ok(node_id) = <[u8; 8]>::try_from(node_id)
        {
            return Ok(Self {
                node_id: u64::from_be_bytes(node_id),
                set: *set == 1,
            });
        }
        Err(Error::new(
            ErrorCode::StorageCorruption,
            "undecodable disk state record",
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn nfr_rel_004_disk_record_v1_round_trips_and_refuses_damage() {
        let record = DiskRecord {
            node_id: 3,
            set: true,
        };
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/space/1/record.bin");
        assert_eq!(record.encode(), fixture);
        assert_eq!(DiskRecord::decode(fixture).unwrap(), record);
        for cut in 0..fixture.len() {
            assert!(DiskRecord::decode(&fixture[..cut]).is_err(), "cut {cut}");
        }
        assert!(DiskRecord::decode(&[fixture, &[0][..]].concat()).is_err());
        for (at, value) in [(0, 2), (9, 2)] {
            let mut damaged = fixture.to_vec();
            damaged[at] = value;
            assert!(DiskRecord::decode(&damaged).is_err());
        }
        for (state, byte) in [(DiskState::ShortOfSpace, b'f'), (DiskState::Slow, b'z')] {
            assert_eq!(state.key(3), [&[2, byte][..], &3u64.to_be_bytes()].concat());
        }
    }
}
