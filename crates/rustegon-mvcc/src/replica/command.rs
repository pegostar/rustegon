// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replicated command and its log encoding, formats v1 and v2 (replication.md "Command format
//! v1"; bulk-import.md §4.1; persisted in the Raft log, so it changes only per
//! implementation-rules.md §6).
//!
//! A command is an **evaluated** write batch (replication.md §3: the proposal is the batch, not
//! the request), so every replica — and every replay after a crash — applies exactly the same
//! storage operations, with no re-evaluation and no dependence on the state it is applied to.
//!
//! Layout (all integers big endian, `bytes` = `len u32 ‖ bytes`):
//! `version u8 (= 1) ‖ ts (wall u64 ‖ logical u32) ‖ op_count u32 ‖ op*`, op = `tag u8 ‖ …`:
//! 1 Put `key bytes ‖ value bytes`; 2 Delete `key bytes`; 3 `SingleDelete` `key bytes`;
//! 4 Merge `key bytes ‖ operand bytes`; 5 `DeleteRange` `start bytes ‖ end bytes` (`start < end`).
//!
//! **Format v2** (FR-BLK-002, bulk-import.md §4.1) = v1 with version byte 2 and one more op:
//! 6 `IngestSst` `file_id (16 B) ‖ len u64 ‖ blake3 (32 B) ‖ span_start bytes ‖ span_end bytes`
//! (`span_start < span_end`): ingest the sideloaded SST `file_id` (checked against `len` and
//! `blake3`), whose keys all lie in `[span_start, span_end)`. In v2 every op 6 follows the
//! batch ops (an op 1–5 after an op 6 is corruption), so decoding and encoding round-trip; the
//! batch ops apply first, then the files. A command without ingests is still written as v1, so
//! every command of an ordinary write keeps its exact v1 bytes; v1 is read as before (an op 6
//! in v1 is corruption).

use bytes::Bytes;
use rustegon_storage::{BatchOp, WriteBatch};

use super::codec::{Reader, put_bytes, put_u32, put_u64};
use crate::{
    error::{MvccError, Result},
    hlc::Timestamp,
};

/// Format version of a command without ingests (module docs).
pub const COMMAND_FORMAT_VERSION: u8 = 1;
/// Format version of a command with ingests (module docs).
pub const COMMAND_FORMAT_VERSION_INGEST: u8 = 2;

/// Op tags of format v1.
const TAG_PUT: u8 = 1;
const TAG_DELETE: u8 = 2;
const TAG_SINGLE_DELETE: u8 = 3;
const TAG_MERGE: u8 = 4;
const TAG_DELETE_RANGE: u8 = 5;
/// Op tag added by format v2.
const TAG_INGEST_SST: u8 = 6;
/// Smallest encoded op: tag + one empty `bytes`.
const MIN_OP_LEN: usize = 1 + 4;

/// One sideloaded SST to ingest (op 6 of format v2, module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestSst {
    /// The file's id: it lives at `<data_dir>/sideload/<hex(file_id)>.sst`.
    pub file_id: [u8; 16],
    /// Its length in bytes, as written.
    pub len: u64,
    /// BLAKE3 of its bytes, as written (the encrypted bytes when the store is encrypted).
    pub blake3: [u8; 32],
    /// Every key of the file is in `[span_start, span_end)`.
    pub span_start: Vec<u8>,
    /// See `span_start`.
    pub span_end: Vec<u8>,
}

/// A command proposed to a range's replica: the storage batch produced by
/// [`MvccWriter`](crate::MvccWriter) plus metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplicaCommand {
    /// HLC timestamp at which the leaseholder evaluated the batch. Applying a command tracks the
    /// largest one in [`RangeAppliedState::max_ts`](super::RangeAppliedState::max_ts) (the
    /// replica's time lag, replication.md §7); it does not order application (the log does).
    pub ts: Timestamp,
    /// The storage operations, applied atomically together with the range's applied state.
    pub batch: WriteBatch,
    /// Sideloaded SSTs ingested after the batch (format v2, bulk import FR-BLK-002).
    pub ingests: Vec<IngestSst>,
}

impl ReplicaCommand {
    /// A command applying `batch`, evaluated at `ts`.
    #[must_use]
    pub fn new(ts: Timestamp, batch: WriteBatch) -> Self {
        Self {
            ts,
            batch,
            ingests: Vec::new(),
        }
    }

    /// A command ingesting `ingests` (format v2), evaluated at `ts`.
    #[must_use]
    pub fn ingest(ts: Timestamp, ingests: Vec<IngestSst>) -> Self {
        Self {
            ts,
            batch: WriteBatch::new(),
            ingests,
        }
    }

    /// Encodes the command: format v1 without ingests, v2 with (module docs).
    ///
    /// # Errors
    /// [`MvccError::InvalidArgument`] if the command cannot be applied (a range delete or an
    /// ingest span with `start >= end`, which the replica would refuse after the command was
    /// already logged) or cannot be encoded (a byte string or op count of 4 GiB or more).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let ops = self.batch.ops();
        let count = u32::try_from(ops.len() + self.ingests.len())
            .map_err(|_| MvccError::InvalidArgument("command with 4 Gi ops or more".into()))?;
        let mut out = Vec::with_capacity(1 + Timestamp::ENCODED_LEN + 4 + 32 * ops.len());
        out.push(if self.ingests.is_empty() {
            COMMAND_FORMAT_VERSION
        } else {
            COMMAND_FORMAT_VERSION_INGEST
        });
        put_u64(&mut out, self.ts.wall);
        put_u32(&mut out, self.ts.logical);
        put_u32(&mut out, count);
        for op in ops {
            match op {
                BatchOp::Put(k, v) => {
                    out.push(TAG_PUT);
                    put_bytes(&mut out, k)?;
                    put_bytes(&mut out, v)?;
                }
                BatchOp::Delete(k) => {
                    out.push(TAG_DELETE);
                    put_bytes(&mut out, k)?;
                }
                BatchOp::SingleDelete(k) => {
                    out.push(TAG_SINGLE_DELETE);
                    put_bytes(&mut out, k)?;
                }
                BatchOp::Merge(k, v) => {
                    out.push(TAG_MERGE);
                    put_bytes(&mut out, k)?;
                    put_bytes(&mut out, v)?;
                }
                BatchOp::DeleteRange(start, end) => {
                    // Validated before logging: an entry the engine refuses would stop the
                    // replica's apply loop for good (every replay would fail the same way).
                    if start >= end {
                        return Err(MvccError::InvalidArgument(
                            "delete_range needs start < end".into(),
                        ));
                    }
                    out.push(TAG_DELETE_RANGE);
                    put_bytes(&mut out, start)?;
                    put_bytes(&mut out, end)?;
                }
            }
        }
        for ingest in &self.ingests {
            // Validated before logging, like a range delete.
            if ingest.span_start >= ingest.span_end {
                return Err(MvccError::InvalidArgument(
                    "ingest span needs start < end".into(),
                ));
            }
            out.push(TAG_INGEST_SST);
            out.extend_from_slice(&ingest.file_id);
            put_u64(&mut out, ingest.len);
            out.extend_from_slice(&ingest.blake3);
            put_bytes(&mut out, &ingest.span_start)?;
            put_bytes(&mut out, &ingest.span_end)?;
        }
        Ok(out)
    }

    /// Decodes a format v1 or v2 command.
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for an unknown version or tag (op 6 in v1), truncation,
    /// trailing bytes, an impossible count, a range delete or ingest span with
    /// `start >= end`, a v2 batch op after an ingest, or a v2 command without ingests. Never
    /// panics.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "replica command");
        let version = r.u8()?;
        if version != COMMAND_FORMAT_VERSION && version != COMMAND_FORMAT_VERSION_INGEST {
            return Err(r.corruption(&format!("unknown format version {version}")));
        }
        let ts = r.ts()?;
        let count = r.count(MIN_OP_LEN)?;
        let mut batch = WriteBatch::new();
        let mut ingests = Vec::new();
        for _ in 0..count {
            let tag = r.u8()?;
            if !ingests.is_empty() && tag != TAG_INGEST_SST {
                return Err(r.corruption("batch op after an ingest"));
            }
            match tag {
                TAG_PUT => {
                    let k = r.bytes()?;
                    batch.put(k, Bytes::copy_from_slice(r.bytes()?));
                }
                TAG_DELETE => {
                    batch.delete(r.bytes()?);
                }
                TAG_SINGLE_DELETE => {
                    batch.single_delete(r.bytes()?);
                }
                TAG_MERGE => {
                    let k = r.bytes()?;
                    batch.merge(k, Bytes::copy_from_slice(r.bytes()?));
                }
                TAG_DELETE_RANGE => {
                    let (start, end) = (r.bytes()?, r.bytes()?);
                    if start >= end {
                        return Err(r.corruption("delete_range with start >= end"));
                    }
                    batch.delete_range(start, end);
                }
                TAG_INGEST_SST if version == COMMAND_FORMAT_VERSION_INGEST => {
                    let file_id = r.array::<16>()?;
                    let len = r.u64()?;
                    let blake3 = r.array::<32>()?;
                    let (span_start, span_end) = (r.bytes()?.to_vec(), r.bytes()?.to_vec());
                    if span_start >= span_end {
                        return Err(r.corruption("ingest span with start >= end"));
                    }
                    ingests.push(IngestSst {
                        file_id,
                        len,
                        blake3,
                        span_start,
                        span_end,
                    });
                }
                tag => return Err(r.corruption(&format!("unknown op tag {tag}"))),
            }
        }
        r.finish()?;
        // The encoder writes v2 only with ingests: anything else would not round-trip.
        if version == COMMAND_FORMAT_VERSION_INGEST && ingests.is_empty() {
            return Err(r.corruption("format v2 command without ingests"));
        }
        Ok(Self { ts, batch, ingests })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn sample() -> ReplicaCommand {
        let mut batch = WriteBatch::new();
        batch
            .put(b"k1", b"v1".to_vec())
            .delete(b"k2")
            .single_delete(b"k3")
            .merge(b"k4", b"\x01".to_vec())
            .delete_range(b"a", b"b");
        ReplicaCommand::new(Timestamp::new(7, 3), batch)
    }

    #[test]
    fn command_round_trips_every_op_kind() {
        let cmd = sample();
        assert_eq!(ReplicaCommand::decode(&cmd.encode().unwrap()).unwrap(), cmd);
        let empty = ReplicaCommand::default();
        assert_eq!(
            empty.encode().unwrap(),
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            ReplicaCommand::decode(&empty.encode().unwrap()).unwrap(),
            empty
        );
    }

    fn ingest_op() -> IngestSst {
        IngestSst {
            file_id: [7; 16],
            len: 4096,
            blake3: [9; 32],
            span_start: b"\x03a".to_vec(),
            span_end: b"\x03b".to_vec(),
        }
    }

    #[test]
    fn tc_blk_002_command_v2_round_trips_and_v1_stays_v1() {
        let mut cmd = sample();
        assert_eq!(cmd.encode().unwrap()[0], COMMAND_FORMAT_VERSION);
        cmd.ingests = vec![ingest_op(), ingest_op()];
        let bytes = cmd.encode().unwrap();
        assert_eq!(bytes[0], COMMAND_FORMAT_VERSION_INGEST);
        assert_eq!(ReplicaCommand::decode(&bytes).unwrap(), cmd);
        for cut in 0..bytes.len() {
            assert!(ReplicaCommand::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        // An op 6 in a v1 command is corruption.
        let mut v1 = bytes;
        v1[0] = COMMAND_FORMAT_VERSION;
        assert!(ReplicaCommand::decode(&v1).is_err());
        let mut bad = ReplicaCommand::ingest(Timestamp::MIN, vec![ingest_op()]);
        bad.ingests[0].span_end = b"\x03a".to_vec();
        assert!(matches!(bad.encode(), Err(MvccError::InvalidArgument(_))));
    }

    #[test]
    fn command_with_inverted_delete_range_is_refused_before_logging() {
        let mut batch = WriteBatch::new();
        batch.delete_range(b"b", b"a");
        let err = ReplicaCommand::new(Timestamp::MIN, batch).encode();
        assert!(matches!(err, Err(MvccError::InvalidArgument(_))));
    }

    #[test]
    fn command_decoder_rejects_damage() {
        let bytes = sample().encode().unwrap();
        for cut in 0..bytes.len() {
            assert!(ReplicaCommand::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(ReplicaCommand::decode(&trailing).is_err());
        let mut version = bytes.clone();
        version[0] = 3;
        assert!(ReplicaCommand::decode(&version).is_err());
        // A v1 command relabelled v2 has no ingest.
        let mut relabelled = bytes.clone();
        relabelled[0] = 2;
        assert!(ReplicaCommand::decode(&relabelled).is_err());
        let mut tag = bytes;
        tag[17] = 9;
        assert!(ReplicaCommand::decode(&tag).is_err());
    }
}
