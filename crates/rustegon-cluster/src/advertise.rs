// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Advertised address records (AC-DRV-003, DEC-067): the address each node announces to clients
//! (`node.advertise`), published by the node itself in the system keyspace so that every node
//! can tell the drivers about all of them (`GetServerInfo`).
//!
//! A record of its own, as the disk space record is: a node of an earlier version ignores a key
//! it does not know.
//!
//! **Format v1** (`0x02 'a' node_id(u64 BE)` → record, fixture
//! `tests/fixtures/formats/advertise/1/record.bin`): `version u8 (= 1) ‖ node_id u64 BE ‖
//! address`, the address UTF-8 up to the end, at most 255 bytes, `host:port`; empty when the
//! node announces none (any more). Decoding refuses anything else (`RGN-5002`).
//!
//! The record is a hint for clients: a stale one costs them a failed connection.

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::keyspace::NS_SYSTEM;

/// Format version of a persisted advertised address record.
pub const ADVERTISE_FORMAT_VERSION: u8 = 1;
/// System sub-namespace byte of the records (`0x02 'a'`, database-engine.md §2.5).
pub const ADVERTISE_SUBSPACE: u8 = b'a';
/// `0x02 'a'`: every record starts with it.
pub const ADVERTISE_PREFIX: [u8; 2] = [NS_SYSTEM, ADVERTISE_SUBSPACE];

/// The system key of node `node_id`'s record.
#[must_use]
pub fn advertise_key(node_id: u64) -> Vec<u8> {
    let mut key = ADVERTISE_PREFIX.to_vec();
    key.extend(node_id.to_be_bytes());
    key
}

/// One node's record (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertiseRecord {
    /// The node.
    pub node_id: u64,
    /// `host:port`, empty: none.
    pub address: String,
}

impl AdvertiseRecord {
    /// Encodes the record (module docs); the configuration bounds the address.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![ADVERTISE_FORMAT_VERSION];
        out.extend(self.node_id.to_be_bytes());
        out.extend(self.address.as_bytes());
        out
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let parsed = bytes
            .strip_prefix(&[ADVERTISE_FORMAT_VERSION])
            .and_then(|rest| rest.split_first_chunk::<8>())
            .filter(|(_, address)| address.len() <= 255)
            .and_then(|(id, address)| Some((id, std::str::from_utf8(address).ok()?)));
        let Some((node_id, address)) = parsed else {
            return Err(Error::new(
                ErrorCode::StorageCorruption,
                "undecodable advertised address record",
            ));
        };
        Ok(Self {
            node_id: u64::from_be_bytes(*node_id),
            address: address.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// DEC-067: the record v1 round trips against its fixture and damage is refused.
    #[test]
    fn ac_drv_003_advertise_record_v1_round_trips_and_refuses_damage() {
        let record = AdvertiseRecord {
            node_id: 3,
            address: "db3.example.com:7700".into(),
        };
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/advertise/1/record.bin");
        assert_eq!(record.encode(), fixture);
        assert_eq!(AdvertiseRecord::decode(fixture).unwrap(), record);
        let none = AdvertiseRecord {
            node_id: 3,
            address: String::new(),
        };
        assert_eq!(AdvertiseRecord::decode(&none.encode()).unwrap(), none);
        let version_2 = [&[2], &fixture[1..]].concat();
        let not_utf8 = [fixture, &[0xFF]].concat();
        let too_long = [fixture, &[b'x'; 255][..]].concat();
        for bad in [&fixture[..8], &version_2, &not_utf8, &too_long, &[]] {
            let err = AdvertiseRecord::decode(bad).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "{bad:?}");
        }
    }
}
