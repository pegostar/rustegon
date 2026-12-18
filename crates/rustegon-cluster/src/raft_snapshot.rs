// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Raft snapshots of a range as SSTs (replication.md §6; FR-REP-001, TC-REP-004).
//!
//! **Generation** (leader, [`generate`], [`generate_spilled`]): one engine snapshot gives the
//! applied state, the configuration and the data at one log position. Each key span of the
//! range becomes one SST holding a range tombstone over the whole span followed by every live
//! key of the span. The spans are disjoint, so the files can be ingested together. The SSTs
//! are written in memory up to the staging threshold and past it to an encrypted staging file
//! ([`crate::staging`], PD-296): plaintext never reaches the leader's disk, and the receiver's
//! copy is encrypted under its own keys by the ingest.
//!
//! **Installation** (receiver, [`install`]): the files go to [`LsmEngine::ingest_files`]. The
//! tombstones clear what the replica held in each span and the entries replace it, the
//! `RangeAppliedState` and the membership value included (they are range-id-local keys of the
//! range), and all files become visible in **one** MANIFEST edit. So the engine holds either
//! its old state or the complete snapshot, whatever the moment of a crash: "clear the span,
//! load the data, set the applied state" is one atomic step of the engine, with no WAL needed.
//! The log half follows (the driver's next batch replaces the log by an empty one positioned
//! after the snapshot); a crash between the two is repaired when the range reopens
//! ([`crate::raft_replica::RaftStore::open_range`]).
//!
//! **Spans.** A snapshot holds the three spans of its range's descriptor
//! ([`RangeDescriptor::spans`], replication.md §2 "Static multi-range placement"): the
//! transaction records anchored in the range (`0x01 'k'`), the range's own range-id-local keys
//! `0x01 'r' range_id`, and its data. For a store that is not split the range is the whole key
//! space of data-model.md §3.2: everything below the range-id-local area, the range's own keys
//! there, and from `0x01 's'` to the end of the layout (`0x02` system, `0x03` user data). Other
//! ranges' keys are left alone. A key at or above the end of the layout stops the generation
//! rather than being silently left out.
//!
//! **Snapshot payload v1** (spoken between versions once the peer transport streams it, so it
//! changes only per implementation-rules.md §6; fixture `tests/fixtures/formats/snapshot/1/`),
//! big endian: `version u8 (= 1) ‖ range_id u64 ‖ index u64 ‖ term u64 ‖ file_count u32 ‖
//! (len u64 ‖ sst bytes)*`. The decoder refuses other versions, truncation and trailing bytes,
//! and never panics.

use std::sync::{Arc, Mutex, PoisonError};

use rustegon_mvcc::{MvccError, RangeAppliedState, ReplicaError, replica::read_applied_state};
use rustegon_raft::{SnapshotData, group::Membership};
use rustegon_sim_api::File;
use rustegon_storage::{
    InternalKey, LsmEngine, Snapshot, StorageError, ValueKind,
    ingest::MemFile,
    range_del::RangeTombstone,
    sst::{FilterPolicy, SstWriter, SstWriterOptions},
};

use crate::{
    raft_apply::membership_key,
    range_desc::{KEYSPACE_END, RangeDescriptor},
    staging::{Spill, SpillTo, Spilled, Staging},
};

/// Format version of the snapshot payload.
pub const SNAPSHOT_FORMAT_VERSION: u8 = 1;

/// A decoded snapshot payload (module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPayload {
    /// The range the snapshot belongs to.
    pub range_id: u64,
    /// Applied index of the snapshot.
    pub index: u64,
    /// Term of the entry at `index`.
    pub term: u64,
    /// The SSTs, one per key span, in key order.
    pub files: Vec<Vec<u8>>,
}

fn corrupt(what: impl Into<String>) -> ReplicaError {
    MvccError::Corruption(what.into()).into()
}

impl SnapshotPayload {
    /// Encodes the payload (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let size: usize = self.files.iter().map(|f| 8 + f.len()).sum();
        let mut out = Vec::with_capacity(29 + size);
        out.push(SNAPSHOT_FORMAT_VERSION);
        for n in [self.range_id, self.index, self.term] {
            out.extend(n.to_be_bytes());
        }
        // A snapshot has a handful of spans.
        out.extend(
            u32::try_from(self.files.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for file in &self.files {
            out.extend((file.len() as u64).to_be_bytes());
            out.extend(file);
        }
        out
    }

    /// Decodes a v1 payload. The bytes come from another node.
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for anything but a well-formed v1 payload (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, ReplicaError> {
        // One parser for the format, the one installs use on files (`Layout`).
        let source = MemFile::from_bytes(bytes.to_vec());
        let layout = Layout::read(&source)?;
        let files = layout
            .files
            .iter()
            .map(|&(at, len)| {
                let len = usize::try_from(len).map_err(|_| corrupt("snapshot payload"))?;
                let mut file = vec![0u8; len];
                source.read_exact_at(&mut file, at).map_err(io_error)?;
                Ok(file)
            })
            .collect::<Result<_, ReplicaError>>()?;
        Ok(Self {
            range_id: layout.range_id,
            index: layout.index,
            term: layout.term,
            files,
        })
    }
}

fn io_error(e: std::io::Error) -> ReplicaError {
    MvccError::from(StorageError::from(e)).into()
}

/// Length of the payload header: `version ‖ range_id ‖ index ‖ term ‖ file_count`.
const HEADER_LEN: usize = 29;

/// Where the parts of a v1 payload lie in a file holding it, read without loading the SSTs:
/// an install streams them from the receiver's staging file (PD-296).
struct Layout {
    range_id: u64,
    index: u64,
    term: u64,
    /// `(offset, length)` of each SST.
    files: Vec<(u64, u64)>,
}

impl Layout {
    /// Reads the header and the length prefixes of the payload filling `source`.
    ///
    /// # Errors
    /// [`MvccError::Corruption`] for anything but a well-formed v1 payload filling `source`
    /// exactly (never panics, whatever the lengths say); I/O errors of `source`.
    fn read(source: &dyn File) -> Result<Self, ReplicaError> {
        let bad = || corrupt("snapshot payload");
        let size = source.size().map_err(io_error)?;
        if size < HEADER_LEN as u64 {
            return Err(bad());
        }
        let mut header = [0u8; HEADER_LEN];
        source.read_exact_at(&mut header, 0).map_err(io_error)?;
        let (&version, rest) = header.split_first().ok_or_else(bad)?;
        if version != SNAPSHOT_FORMAT_VERSION {
            return Err(bad());
        }
        let (range_id, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let (index, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let (term, rest) = rest.split_first_chunk::<8>().ok_or_else(bad)?;
        let count: [u8; 4] = rest.try_into().map_err(|_| bad())?;
        let (range_id, index, term) = (
            u64::from_be_bytes(*range_id),
            u64::from_be_bytes(*index),
            u64::from_be_bytes(*term),
        );
        let mut at = HEADER_LEN as u64;
        let mut files = Vec::new();
        for _ in 0..u32::from_be_bytes(count) {
            // Every SST costs its 8-byte prefix: a lying count stops at the end of `source`.
            if size - at < 8 {
                return Err(bad());
            }
            let mut len = [0u8; 8];
            source.read_exact_at(&mut len, at).map_err(io_error)?;
            let len = u64::from_be_bytes(len);
            at += 8;
            if size - at < len {
                return Err(bad());
            }
            files.push((at, len));
            at += len;
        }
        if at != size {
            return Err(bad());
        }
        Ok(Self {
            range_id,
            index,
            term,
            files,
        })
    }
}

/// A read-only window `[offset, offset + len)` of a shared file: one SST of a payload.
struct Slice {
    source: Arc<dyn File>,
    offset: u64,
    len: u64,
}

impl File for Slice {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.len)
        {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.source.read_exact_at(buf, self.offset + offset)
    }

    fn append(&mut self, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("a snapshot file is read-only"))
    }

    fn sync_data(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.len)
    }
}

/// Builds the snapshot of `range_id` at the engine's current applied state (module docs), in
/// memory.
///
/// # Errors
/// As [`generate_spilled`].
pub fn generate(engine: &LsmEngine, range_id: u64) -> Result<SnapshotData, ReplicaError> {
    generate_spilled(engine, range_id, None).map(|(data, _)| data)
}

/// The SST writer's file: appends go to the shared [`Spill`].
struct SpillSink(Arc<Mutex<Spill>>);

impl File for SpillSink {
    fn read_exact_at(&self, _: &mut [u8], _: u64) -> std::io::Result<()> {
        Err(std::io::Error::other(
            "a snapshot being generated is write-only",
        ))
    }

    fn append(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .append(buf)
    }

    fn sync_data(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.0.lock().unwrap_or_else(PoisonError::into_inner).len())
    }
}

/// As [`generate`], with the SSTs written to a spill (`staging::Spill`, PD-296, leader side): past
/// `spill.threshold` bytes they go to an encrypted staging file at `spill.path` instead of
/// memory. The SST writer streams (it buffers one data block and the index partitions), so
/// a generation holds at most the threshold, one 1 MiB staging record and the SSTs' indexes in
/// memory, whatever the size of the range.
///
/// Returns the snapshot and, when it was staged, the payload as a read-only file (header and
/// length prefixes in memory, the SSTs read from the staging file, which is deleted with the
/// last handle): the snapshot's `data` is then empty. Without `spill`, or below the threshold,
/// `data` holds the payload and nothing touches the disk.
///
/// # Errors
/// Storage and staging I/O errors; [`MvccError::Corruption`] for an undecodable applied state
/// or configuration; [`MvccError::InvalidArgument`] for a key past the end of the layout.
pub fn generate_spilled(
    engine: &LsmEngine,
    range_id: u64,
    spill: Option<SpillTo>,
) -> Result<(SnapshotData, Option<Arc<dyn File>>), ReplicaError> {
    generate_range(engine, &RangeDescriptor::whole(range_id), spill)
}

/// As [`generate_spilled`] for one range of a pre-split: the snapshot holds the spans of
/// `range` only ([`RangeDescriptor::spans`]), so installing it leaves the other ranges of the
/// receiver alone.
///
/// # Errors
/// As [`generate_spilled`].
pub fn generate_range(
    engine: &LsmEngine,
    range: &RangeDescriptor,
    spill: Option<SpillTo>,
) -> Result<(SnapshotData, Option<Arc<dyn File>>), ReplicaError> {
    generate_range_at(engine, &engine.snapshot(), range, spill)
}

/// As [`generate_range`], from the engine snapshot `snap`: the applied state, the membership
/// and the data all come from it, so a caller may take `snap` (and the descriptor) at one
/// instant and generate later, while the store keeps applying (PD-753).
///
/// # Errors
/// As [`generate_spilled`].
pub fn generate_range_at(
    engine: &LsmEngine,
    snap: &Snapshot,
    range: &RangeDescriptor,
    spill: Option<SpillTo>,
) -> Result<(SnapshotData, Option<Arc<dyn File>>), ReplicaError> {
    let range_id = range.range_id;
    let state = match engine
        .get(&RangeAppliedState::engine_key(range_id), Some(snap))
        .map_err(MvccError::from)?
    {
        Some(bytes) => RangeAppliedState::decode(&bytes)?,
        None => RangeAppliedState::initial(range_id),
    };
    let membership = engine
        .get(&membership_key(range_id), Some(snap))
        .map_err(MvccError::from)?
        .map(|bytes| Membership::decode(&bytes))
        .transpose()
        .map_err(|e| corrupt(format!("range {range_id}: {e}")))?;
    let storage = |e| ReplicaError::from(MvccError::from(e));
    let mut it = engine.iterator(Some(snap)).map_err(storage)?;
    let options = SstWriterOptions {
        // The receiver reads the file once, front to back.
        filter: FilterPolicy::Disabled,
        ..SstWriterOptions::default()
    };
    let sink = Arc::new(Mutex::new(Spill::new(spill)));
    let written = || sink.lock().unwrap_or_else(PoisonError::into_inner).len();
    // `(offset, length)` of each SST in the spill, back to back.
    let mut files = Vec::new();
    for (start, end) in range.spans()? {
        let at = written();
        let mut writer = SstWriter::new(Box::new(SpillSink(Arc::clone(&sink))), options.clone());
        // Seqnos are replaced by the receiver's global seqno at ingest.
        writer
            .add_range_tombstone(RangeTombstone {
                start: start.clone(),
                end: end.clone(),
                seqno: 0,
            })
            .map_err(storage)?;
        it.seek(&start).map_err(storage)?;
        while it.valid() && it.key() < end.as_slice() {
            let key = InternalKey::new(it.key(), 0, ValueKind::Put);
            writer.add(key.as_bytes(), &it.value()).map_err(storage)?;
            it.next().map_err(storage)?;
        }
        writer.finish().map_err(storage)?;
        files.push((at, written() - at));
    }
    it.seek(&KEYSPACE_END).map_err(storage)?;
    if it.valid() {
        return Err(MvccError::InvalidArgument(format!(
            "range {range_id}: a key past the end of the layout cannot be snapshotted"
        ))
        .into());
    }
    drop(it);
    let spilled = Arc::try_unwrap(sink)
        .map_err(|_| corrupt("snapshot generation: the SST sink is still shared"))?
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner)
        .finish()
        .map_err(io_error)?;
    let mut snapshot = SnapshotData {
        index: state.applied_index,
        term: state.applied_term,
        membership,
        data: Vec::new(),
    };
    let header = PayloadHeader {
        range_id,
        index: state.applied_index,
        term: state.applied_term,
    };
    match spilled {
        Spilled::Memory(bytes) => {
            let slice = |&(at, len): &(u64, u64)| {
                let (at, len) = (usize::try_from(at).ok()?, usize::try_from(len).ok()?);
                bytes.get(at..at.checked_add(len)?).map(<[u8]>::to_vec)
            };
            let files = files
                .iter()
                .map(slice)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| corrupt("snapshot generation: SST outside the spill"))?;
            snapshot.data = SnapshotPayload {
                range_id,
                index: header.index,
                term: header.term,
                files,
            }
            .encode();
            Ok((snapshot, None))
        }
        Spilled::Staged(staging) => {
            let view: Arc<dyn File> = Arc::new(PayloadView::new(
                &header,
                &Arc::<Staging>::from(staging),
                &files,
            ));
            Ok((snapshot, Some(view)))
        }
    }
}

/// The fixed fields of a payload header.
struct PayloadHeader {
    range_id: u64,
    index: u64,
    term: u64,
}

/// A v1 payload read as one file without being assembled: the header and the length prefixes
/// in memory, each SST a window of `source` (a staging file holding them back to back).
struct PayloadView {
    /// `(offset in the payload, part)`, in order.
    parts: Vec<(u64, Part)>,
    size: u64,
}

enum Part {
    Bytes(Vec<u8>),
    /// `[offset, offset + len)` of the source.
    Window(Arc<dyn File>, u64, u64),
}

impl Part {
    fn len(&self) -> u64 {
        match self {
            Self::Bytes(b) => b.len() as u64,
            Self::Window(_, _, len) => *len,
        }
    }
}

impl PayloadView {
    fn new(header: &PayloadHeader, source: &Arc<Staging>, files: &[(u64, u64)]) -> Self {
        let mut head = vec![SNAPSHOT_FORMAT_VERSION];
        for n in [header.range_id, header.index, header.term] {
            head.extend(n.to_be_bytes());
        }
        // A snapshot has a handful of spans.
        head.extend(u32::try_from(files.len()).unwrap_or(u32::MAX).to_be_bytes());
        let mut parts = Vec::new();
        let mut size = 0;
        let mut push = |part: Part| {
            let len = part.len();
            parts.push((size, part));
            size += len;
        };
        push(Part::Bytes(head));
        for &(at, len) in files {
            push(Part::Bytes(len.to_be_bytes().to_vec()));
            push(Part::Window(Arc::clone(source) as _, at, len));
        }
        Self { parts, size }
    }
}

impl File for PayloadView {
    fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.size)
        {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        while !buf.is_empty() {
            // The part holding `offset`: the last one starting at or before it.
            let i = self.parts.partition_point(|(start, _)| *start <= offset) - 1;
            let (start, part) = &self.parts[i];
            let within = offset - start;
            let n = buf
                .len()
                .min(usize::try_from(part.len() - within).unwrap_or(usize::MAX));
            let (head, tail) = std::mem::take(&mut buf).split_at_mut(n);
            match part {
                Part::Bytes(bytes) => {
                    let from = usize::try_from(within).map_err(std::io::Error::other)?;
                    head.copy_from_slice(&bytes[from..from + n]);
                }
                Part::Window(source, at, _) => source.read_exact_at(head, at + within)?,
            }
            buf = tail;
            offset += n as u64;
        }
        Ok(())
    }

    fn append(&mut self, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("a snapshot payload is read-only"))
    }

    fn sync_data(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn size(&self) -> std::io::Result<u64> {
        Ok(self.size)
    }
}

/// Installs `snapshot` of `range_id` on `engine` atomically (module docs) and returns the
/// applied state it carries. On `Ok` the snapshot is durable. Copies the payload; the store
/// hands its own over to [`install_from`].
///
/// # Errors
/// As [`install_from`].
pub fn install(
    engine: &LsmEngine,
    range_id: u64,
    snapshot: &SnapshotData,
) -> Result<RangeAppliedState, ReplicaError> {
    let source: Arc<dyn File> = Arc::new(MemFile::from_bytes(snapshot.data.clone()));
    install_from(engine, range_id, (snapshot.index, snapshot.term), &source)
}

/// The descriptor of `range_id` the payload filling `source` carries, read before it is
/// installed (replication.md §2 "Splits and merges": an install that widens the range must
/// first stop the local ranges it covers). `None` for a payload without one (a store that
/// predates descriptors).
///
/// # Errors
/// As [`install_from`] for the payload; storage errors reading an SST.
pub fn peek_descriptor(
    range_id: u64,
    source: &Arc<dyn File>,
) -> Result<Option<RangeDescriptor>, ReplicaError> {
    let layout = Layout::read(&**source)?;
    let key = crate::range_desc::descriptor_key(range_id);
    for &(offset, len) in &layout.files {
        let file: Box<dyn File> = Box::new(Slice {
            source: Arc::clone(source),
            offset,
            len,
        });
        let reader = rustegon_storage::sst::SstReader::open(
            file,
            rustegon_storage::sst::SstReaderOptions::default(),
        )
        .map_err(MvccError::from)?;
        if let Some(entry) = reader
            .get(&key, rustegon_storage::MAX_SEQNO)
            .map_err(MvccError::from)?
            && entry.kind == ValueKind::Put
        {
            return RangeDescriptor::decode(&entry.value).map(Some);
        }
    }
    Ok(None)
}

/// Installs the payload filling `source` as the snapshot of `range_id` at `(index, term)`
/// (module docs). The SSTs are read from `source` as the ingest goes, never loaded whole: a
/// snapshot received into an encrypted staging file is installed from that file (PD-296), so
/// the memory of an install does not grow with the range.
///
/// # Errors
/// [`MvccError::Corruption`] for a payload that does not decode, that names another position
/// than the Raft metadata, or that does not carry its own applied state; storage errors (the
/// engine then still holds its previous state).
pub fn install_from(
    engine: &LsmEngine,
    range_id: u64,
    (index, term): (u64, u64),
    source: &Arc<dyn File>,
) -> Result<RangeAppliedState, ReplicaError> {
    let layout = Layout::read(&**source)?;
    if (layout.range_id, layout.index, layout.term) != (range_id, index, term) {
        return Err(corrupt(format!(
            "snapshot of range {} at {}/{} delivered as range {range_id} at {index}/{term}",
            layout.range_id, layout.index, layout.term
        )));
    }
    let files: Vec<(String, Box<dyn File>)> = layout
        .files
        .iter()
        .enumerate()
        .map(|(i, &(offset, len))| {
            let file: Box<dyn File> = Box::new(Slice {
                source: Arc::clone(source),
                offset,
                len,
            });
            (format!("snapshot file {i} of range {range_id}"), file)
        })
        .collect();
    engine.ingest_files(files).map_err(MvccError::from)?;
    let state = read_applied_state(engine, range_id)?;
    if (state.applied_index, state.applied_term) != (index, term) {
        return Err(corrupt(format!(
            "snapshot of range {range_id} at {index}/{term} holds the applied state {}/{}",
            state.applied_index, state.applied_term
        )));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc_rep_004_snapshot_payload_round_trips_and_refuses_damage() {
        let payload = SnapshotPayload {
            range_id: 3,
            index: 42,
            term: 7,
            files: vec![b"sst-a".to_vec(), Vec::new()],
        };
        // Spoken between versions once the transport streams it: a fixture, never changed.
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/snapshot/1/payload.bin");
        assert_eq!(payload.encode(), fixture);
        assert_eq!(SnapshotPayload::decode(fixture).unwrap(), payload);
        for cut in 0..fixture.len() {
            assert!(
                SnapshotPayload::decode(&fixture[..cut]).is_err(),
                "cut {cut}"
            );
        }
        assert!(SnapshotPayload::decode(&[fixture, &[0][..]].concat()).is_err());
        let mut other = fixture.to_vec();
        other[0] = 2;
        assert!(SnapshotPayload::decode(&other).is_err(), "unknown version");
    }

    #[test]
    fn tc_rep_004_spans_are_disjoint_and_ordered() {
        let [a, b, c] = RangeDescriptor::whole(3).spans().unwrap();
        for (lo, hi) in [&a, &b, &c] {
            assert!(lo < hi);
        }
        assert!(a.1 < b.0 && b.1 < c.0, "{a:?} {b:?} {c:?}");
        assert!(RangeDescriptor::whole(u64::MAX).spans().is_err());
    }
}
