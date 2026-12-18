// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Locality records (FR-MDC-001, PD-770; distributed-architecture.md §5 "Node-declared
//! localities"): the locality tiers each node declares (`node.locality`), published by the node
//! itself in the system keyspace so that every node's allocator ranks placements by the
//! localities the nodes gave, not by a list repeated in every node's configuration.
//!
//! **Format v1** (`0x02 'y' node_id(u64 BE)` → record, fixture
//! `tests/fixtures/formats/locality/1/record.bin`), big endian: `version u8 (= 1) ‖ node_id u64
//! ‖ count u8 ‖ (tier ‖ value)*`, each text `len u8 ‖ UTF-8 bytes`, 1 to 255 bytes. Decoding
//! refuses another version, an empty or non-UTF-8 text, truncation and trailing bytes
//! (`RGN-5002`).
//!
//! The localities only steer placement: a stale or missing record makes a placement less
//! diverse, never unsafe; every move keeps its own safety rules (`allocator`).

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::keyspace::NS_SYSTEM;

/// Format version of a persisted locality record.
pub const LOCALITY_FORMAT_VERSION: u8 = 1;
/// System sub-namespace byte of the locality records (`0x02 'y'`, database-engine.md §2.5).
pub const LOCALITY_SUBSPACE: u8 = b'y';
/// `0x02 'y'`: every locality record starts with it.
pub const LOCALITY_PREFIX: [u8; 2] = [NS_SYSTEM, LOCALITY_SUBSPACE];

/// The system key of node `node_id`'s record: `0x02 'y' node_id(u64 BE)`.
#[must_use]
pub fn locality_key(node_id: u64) -> Vec<u8> {
    let mut key = LOCALITY_PREFIX.to_vec();
    key.extend(node_id.to_be_bytes());
    key
}

/// One node's declared locality (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalityRecord {
    /// The node.
    pub node_id: u64,
    /// Its tiers, widest first (`[("region", "eu"), ("zone", "a")]`); empty: none declared.
    pub tiers: Vec<(String, String)>,
}

fn corrupt() -> Error {
    Error::new(ErrorCode::StorageCorruption, "undecodable locality record")
}

impl LocalityRecord {
    /// Encodes the record (module docs).
    ///
    /// # Errors
    /// `RGN-1001` for more than 255 tiers or a tier name or value that is empty or longer than
    /// 255 bytes: the record cannot say it.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let too_much = || {
            Error::new(
                ErrorCode::InvalidArgument,
                "a locality has at most 255 tiers, each name and value 1 to 255 bytes",
            )
            .with_detail("field", "node.locality")
        };
        let mut out = vec![LOCALITY_FORMAT_VERSION];
        out.extend(self.node_id.to_be_bytes());
        out.push(u8::try_from(self.tiers.len()).map_err(|_| too_much())?);
        for text in self.tiers.iter().flat_map(|(tier, value)| [tier, value]) {
            let len = u8::try_from(text.len()).map_err(|_| too_much())?;
            if len == 0 {
                return Err(too_much());
            }
            out.push(len);
            out.extend(text.as_bytes());
        }
        Ok(out)
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = bytes.split_first().ok_or_else(corrupt)?;
        let (node_id, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let (&count, mut rest) = rest.split_first().ok_or_else(corrupt)?;
        if version != LOCALITY_FORMAT_VERSION {
            return Err(corrupt());
        }
        let mut text = || {
            let (&len, tail) = rest.split_first().ok_or_else(corrupt)?;
            let (bytes, tail) = tail
                .split_at_checked(usize::from(len))
                .ok_or_else(corrupt)?;
            if bytes.is_empty() {
                return Err(corrupt());
            }
            rest = tail;
            String::from_utf8(bytes.to_vec()).map_err(|_| corrupt())
        };
        let mut tiers = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            tiers.push((text()?, text()?));
        }
        if !rest.is_empty() {
            return Err(corrupt());
        }
        Ok(Self {
            node_id: u64::from_be_bytes(*node_id),
            tiers,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// TC-MDC-001 (PD-770): the record v1 round trips against its fixture and every damage is
    /// refused.
    #[test]
    fn tc_mdc_001_locality_record_v1_round_trips_and_refuses_damage() {
        let record = LocalityRecord {
            node_id: 3,
            tiers: vec![("region".into(), "eu".into()), ("zone".into(), "a".into())],
        };
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/locality/1/record.bin");
        assert_eq!(record.encode().unwrap(), fixture);
        assert_eq!(LocalityRecord::decode(fixture).unwrap(), record);
        for cut in 0..fixture.len() {
            let err = LocalityRecord::decode(&fixture[..cut]).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "cut {cut}");
        }
        assert!(LocalityRecord::decode(&[fixture, &[0][..]].concat()).is_err());
        let with = |at: usize, byte: u8| {
            let mut bytes = fixture.to_vec();
            bytes[at] = byte;
            LocalityRecord::decode(&bytes)
        };
        assert!(with(0, 2).is_err(), "unknown version");
        assert!(with(10, 0).is_err(), "empty tier name");
        assert!(with(11, 0xFF).is_err(), "not UTF-8");
        let none = LocalityRecord {
            node_id: 9,
            tiers: Vec::new(),
        };
        assert_eq!(
            LocalityRecord::decode(&none.encode().unwrap()).unwrap(),
            none
        );
        let long = LocalityRecord {
            node_id: 1,
            tiers: vec![("zone".into(), "a".repeat(256))],
        };
        assert_eq!(
            long.encode().unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        let empty = LocalityRecord {
            node_id: 1,
            tiers: vec![("zone".into(), String::new())],
        };
        assert!(empty.encode().is_err());
        assert_eq!(
            locality_key(3),
            [&LOCALITY_PREFIX[..], &3u64.to_be_bytes()].concat()
        );
    }
}
