// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Cluster version (FR-OPS-004, PD-777; database-engine.md §8.1): which binary versions may
//! serve a cluster, the two persisted records, and the precondition of a finalization.
//!
//! A version is `major.minor`; the patch level never takes part. A binary serves a cluster
//! whose version `cv` satisfies `minimum supported ≤ cv ≤ binary version`.
//!
//! **Cluster version record v1** (`0x02 'v'`, fixture
//! `tests/fixtures/formats/cluster_version/1/record.bin`), big endian, 13 bytes: `format u8
//! (= 1) ‖ major u16 ‖ minor u16 ‖ since_wall_ns u64`.
//!
//! **Node version record v1** (`0x02 'v' node_id(u64 BE)`, fixture
//! `tests/fixtures/formats/node_version/1/record.bin`), 21 bytes: `format u8 (= 1) ‖ node_id
//! u64 ‖ major u16 ‖ minor u16 ‖ since_wall_ns u64`: the binary version a node runs and since
//! when.
//!
//! Decoding refuses another format byte, truncation and trailing bytes (`RGN-5002`).
//!
//! This module only decides; the transactions that read and write the records are the
//! engine's (the node version write reads the cluster version, the finalization reads every
//! node version: the two cannot both commit, which is what makes a rollback safe).

use std::fmt;

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::keyspace::NS_SYSTEM;

/// Format version of both persisted records.
pub const VERSION_FORMAT_VERSION: u8 = 1;
/// System sub-namespace byte of the version records (`0x02 'v'`, database-engine.md §2.5).
pub const VERSION_SUBSPACE: u8 = b'v';
/// `0x02 'v'`: the cluster version record's key, and the prefix of every node version record.
pub const VERSION_PREFIX: [u8; 2] = [NS_SYSTEM, VERSION_SUBSPACE];

/// The system key of node `node_id`'s version record: `0x02 'v' node_id(u64 BE)`.
#[must_use]
pub fn node_version_key(node_id: u64) -> Vec<u8> {
    let mut key = VERSION_PREFIX.to_vec();
    key.extend(node_id.to_be_bytes());
    key
}

/// A `major.minor` version (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Major.
    pub major: u16,
    /// Minor.
    pub minor: u16,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl Version {
    /// Reads `major.minor`, ignoring what follows the minor (`0.3`, `0.3.0`,
    /// `0.3.0-dev.12+gabc`).
    ///
    /// # Errors
    /// `RGN-1001` when the text does not start with two decimal fields that fit `u16`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut fields = text.trim().splitn(3, '.');
        let mut field = || fields.next().and_then(|f| f.parse::<u16>().ok());
        match (field(), field()) {
            (Some(major), Some(minor)) => Ok(Self { major, minor }),
            _ => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("not a major.minor version: {text:?}"),
            )),
        }
    }

    /// The minimum cluster version a binary of this version supports: the previous minor.
    // shortcut: an x.0 binary supports only x.0; at the first x.0 release with a predecessor,
    // return the last minor of x-1 here (database-engine.md §8.1).
    #[must_use]
    pub fn minimum_supported(self) -> Self {
        Self {
            major: self.major,
            minor: self.minor.saturating_sub(1),
        }
    }

    /// Whether a binary of this version may serve a cluster at `cluster`.
    ///
    /// # Errors
    /// `RGN-5007` (details `binary`, `cluster`, `minimum`) when it may not.
    pub fn check_serves(self, cluster: Self) -> Result<(), Error> {
        let minimum = self.minimum_supported();
        if minimum <= cluster && cluster <= self {
            return Ok(());
        }
        Err(Error::new(
            ErrorCode::VersionIncompatible,
            format!(
                "this binary ({self}) serves cluster versions {minimum} to {self}, \
                 the cluster is at {cluster}"
            ),
        )
        .with_detail("binary", self.to_string())
        .with_detail("cluster", cluster.to_string())
        .with_detail("minimum", minimum.to_string()))
    }

    /// Whether the cluster at `cluster` may use what version `self` introduced (a gate).
    #[must_use]
    pub fn is_active(self, cluster: Self) -> bool {
        cluster >= self
    }
}

/// The version a finalization run by a `binary` node moves the cluster to: every member that
/// is not decommissioned (`members`: node id and its node version record, if any) must run
/// `binary`, and `binary` must serve the current `cluster` version. Equal to `cluster` when
/// there is nothing to finalize.
///
/// # Errors
/// `RGN-2009` (detail `blocked_by`: the node ids not on `binary`, comma separated) while a
/// member runs another version or has not published one; `RGN-5007` when `binary` may not
/// serve `cluster`.
pub fn finalize_target(
    binary: Version,
    cluster: Version,
    members: &[(u64, Option<Version>)],
) -> Result<Version, Error> {
    binary.check_serves(cluster)?;
    let blocked: Vec<String> = members
        .iter()
        .filter(|(_, version)| *version != Some(binary))
        .map(|(node, _)| node.to_string())
        .collect();
    if blocked.is_empty() {
        return Ok(binary);
    }
    Err(Error::new(
        ErrorCode::PreconditionFailed,
        format!(
            "the cluster cannot be finalized at {binary}: nodes {} do not run it",
            blocked.join(", ")
        ),
    )
    .with_detail("reason", "nodes_not_upgraded")
    .with_detail("blocked_by", blocked.join(",")))
}

fn corrupt() -> Error {
    Error::new(ErrorCode::StorageCorruption, "undecodable version record")
}

/// The cluster version record (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClusterVersionRecord {
    /// The cluster version.
    pub version: Version,
    /// Wall clock (ns since the Unix epoch) of the write that set it.
    pub since_wall_ns: u64,
}

/// A node version record (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeVersionRecord {
    /// The node.
    pub node_id: u64,
    /// The binary version it runs.
    pub version: Version,
    /// Wall clock (ns since the Unix epoch) of the start that first published it.
    pub since_wall_ns: u64,
}

fn encode_tail(out: &mut Vec<u8>, version: Version, since_wall_ns: u64) {
    out.extend(version.major.to_be_bytes());
    out.extend(version.minor.to_be_bytes());
    out.extend(since_wall_ns.to_be_bytes());
}

fn decode_tail(tail: &[u8]) -> Result<(Version, u64), Error> {
    let tail: &[u8; 12] = tail.try_into().map_err(|_| corrupt())?;
    let (major, rest) = tail.split_at(2);
    let (minor, since) = rest.split_at(2);
    let u16_of = |b: &[u8]| b.try_into().map(u16::from_be_bytes).map_err(|_| corrupt());
    Ok((
        Version {
            major: u16_of(major)?,
            minor: u16_of(minor)?,
        },
        since
            .try_into()
            .map(u64::from_be_bytes)
            .map_err(|_| corrupt())?,
    ))
}

impl ClusterVersionRecord {
    /// Encodes the record (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION_FORMAT_VERSION];
        encode_tail(&mut out, self.version, self.since_wall_ns);
        out
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&format, tail) = bytes.split_first().ok_or_else(corrupt)?;
        if format != VERSION_FORMAT_VERSION {
            return Err(corrupt());
        }
        let (version, since_wall_ns) = decode_tail(tail)?;
        Ok(Self {
            version,
            since_wall_ns,
        })
    }
}

impl NodeVersionRecord {
    /// Encodes the record (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION_FORMAT_VERSION];
        out.extend(self.node_id.to_be_bytes());
        encode_tail(&mut out, self.version, self.since_wall_ns);
        out
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&format, rest) = bytes.split_first().ok_or_else(corrupt)?;
        let (node_id, tail) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        if format != VERSION_FORMAT_VERSION {
            return Err(corrupt());
        }
        let (version, since_wall_ns) = decode_tail(tail)?;
        Ok(Self {
            node_id: u64::from_be_bytes(*node_id),
            version,
            since_wall_ns,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const fn v(major: u16, minor: u16) -> Version {
        Version { major, minor }
    }

    /// TC-ENG-005 (PD-777): both records v1 round trip against their fixtures and every damage
    /// is refused.
    #[test]
    fn tc_eng_005_version_records_v1_round_trip_and_refuse_damage() {
        let cluster = ClusterVersionRecord {
            version: v(0, 3),
            since_wall_ns: 0x0102_0304_0506_0708,
        };
        let node = NodeVersionRecord {
            node_id: 3,
            version: v(0, 4),
            since_wall_ns: 0x0102_0304_0506_0708,
        };
        // Persisted: fixtures, never changed (implementation-rules.md §6).
        let cluster_fixture: &[u8] =
            include_bytes!("../tests/fixtures/formats/cluster_version/1/record.bin");
        let node_fixture: &[u8] =
            include_bytes!("../tests/fixtures/formats/node_version/1/record.bin");
        assert_eq!(cluster.encode(), cluster_fixture);
        assert_eq!(node.encode(), node_fixture);
        assert_eq!(
            ClusterVersionRecord::decode(cluster_fixture).unwrap(),
            cluster
        );
        assert_eq!(NodeVersionRecord::decode(node_fixture).unwrap(), node);
        for cut in 0..cluster_fixture.len() {
            let err = ClusterVersionRecord::decode(&cluster_fixture[..cut]).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "cut {cut}");
        }
        for cut in 0..node_fixture.len() {
            let err = NodeVersionRecord::decode(&node_fixture[..cut]).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "cut {cut}");
        }
        assert!(ClusterVersionRecord::decode(&[cluster_fixture, &[0][..]].concat()).is_err());
        assert!(NodeVersionRecord::decode(&[node_fixture, &[0][..]].concat()).is_err());
        let mut other_format = cluster_fixture.to_vec();
        other_format[0] = 2;
        assert!(ClusterVersionRecord::decode(&other_format).is_err());
        let mut other_format = node_fixture.to_vec();
        other_format[0] = 2;
        assert!(NodeVersionRecord::decode(&other_format).is_err());
        // The two kinds differ in length, so one never decodes as the other.
        assert!(ClusterVersionRecord::decode(node_fixture).is_err());
        assert!(NodeVersionRecord::decode(cluster_fixture).is_err());
        assert_eq!(
            node_version_key(3),
            [&VERSION_PREFIX[..], &3u64.to_be_bytes()].concat()
        );
    }

    /// TC-ENG-006 (PD-777): a binary serves its own minor and the previous one, nothing else.
    #[test]
    fn tc_eng_006_a_binary_serves_its_minor_and_the_previous_one_only() {
        assert!(v(0, 4).check_serves(v(0, 4)).is_ok());
        assert!(v(0, 4).check_serves(v(0, 3)).is_ok(), "not finalized yet");
        for cluster in [v(0, 2), v(0, 5), v(1, 4), v(1, 0)] {
            let err = v(0, 4).check_serves(cluster).unwrap_err();
            assert_eq!(err.code(), ErrorCode::VersionIncompatible, "{cluster}");
        }
        // An x.0 binary has no previous minor.
        assert!(v(1, 0).check_serves(v(1, 0)).is_ok());
        assert!(v(1, 0).check_serves(v(0, 9)).is_err());
        assert!(v(0, 4).is_active(v(0, 4)) && !v(0, 4).is_active(v(0, 3)));
    }

    #[test]
    fn tc_eng_005_version_text() {
        for text in ["0.3", "0.3.0", " 0.3.0-dev.12+gabc\n"] {
            assert_eq!(Version::parse(text).unwrap(), v(0, 3), "{text}");
        }
        for text in ["", "3", "a.b", "0.x.1", "70000.1"] {
            let err = Version::parse(text).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{text}");
        }
        assert_eq!(v(1, 12).to_string(), "1.12");
        assert!(v(0, 10) > v(0, 9) && v(1, 0) > v(0, 10));
    }

    /// TC-ENG-005 (PD-777): a finalization needs every member on the finalizing binary.
    #[test]
    fn tc_eng_005_finalization_needs_every_member_on_the_new_binary() {
        let all = [(1, Some(v(0, 4))), (2, Some(v(0, 4))), (3, Some(v(0, 4)))];
        assert_eq!(finalize_target(v(0, 4), v(0, 3), &all).unwrap(), v(0, 4));
        // Nothing to finalize: the same version again.
        assert_eq!(finalize_target(v(0, 4), v(0, 4), &all).unwrap(), v(0, 4));
        // One node still on N, one that never published.
        let mixed = [(1, Some(v(0, 4))), (2, Some(v(0, 3))), (3, None)];
        let err = finalize_target(v(0, 4), v(0, 3), &mixed).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.details().get("blocked_by").map(String::as_str),
            Some("2,3")
        );
        // A node on N cannot finalize the others' N+1 (they are listed as blocking)…
        assert!(finalize_target(v(0, 3), v(0, 3), &all).is_err());
        // …and a binary two minors ahead cannot finalize at all.
        let ahead = [(1, Some(v(0, 5)))];
        let err = finalize_target(v(0, 5), v(0, 3), &ahead).unwrap_err();
        assert_eq!(err.code(), ErrorCode::VersionIncompatible);
    }
}
