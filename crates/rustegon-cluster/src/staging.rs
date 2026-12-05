// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Encrypted staging files of snapshots, on both sides of a transfer (replication.md §6;
//! FR-REP-001, FR-EAR-001, PD-296, PD-298).
//!
//! A snapshot larger than the staging threshold is never held whole in memory: the receiver
//! reassembles it into a staging file (`peer::receive`), and the leader generates it into one
//! (`Spill`, `raft_snapshot::generate_spilled`). Range data must not reach the disk in plain
//! text, whether the store is encrypted or not, so a staging file is sealed record by record
//! with AES-256-GCM (`FileCipher`, nonce = record number) under a key drawn for that file and
//! held only in memory: no key registry is involved, the file is useless once the process ends,
//! and it is deleted when the `Staging` value is dropped. Read back, it is the plaintext
//! ([`File`]), decrypted and authenticated one record (at most 1 MiB) at a time.

use std::{
    io,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
};

use rustegon_raft::wire::SNAPSHOT_CHUNK_LEN;
use rustegon_sim_api::{File, FileSystem, Rng};
use rustegon_storage::encryption::{FileCipher, SecretKey};
use tracing::warn;

/// One sealed record of a staging file.
#[derive(Clone, Copy)]
struct Record {
    /// Offset of the sealed record in the file.
    at: u64,
    /// Length of the sealed record (plaintext + tag).
    sealed: usize,
    /// Offset of its plaintext in the staged data.
    plain_at: u64,
}

/// An encrypted staging file (module docs). Once complete, it reads as the plaintext data
/// ([`File`], read-only).
pub(crate) struct Staging {
    fs: Arc<dyn FileSystem>,
    path: PathBuf,
    file: Box<dyn File>,
    cipher: FileCipher,
    /// The sealed records, in order.
    records: Vec<Record>,
    /// Bytes written to the file.
    size: u64,
    /// Plaintext bytes staged.
    plain_size: u64,
    /// The last record decrypted: the ingest reads an SST block by block, mostly in order.
    last: Mutex<Option<(usize, Vec<u8>)>>,
}

impl Staging {
    pub(crate) fn create(
        fs: &Arc<dyn FileSystem>,
        rng: &dyn Rng,
        path: PathBuf,
    ) -> io::Result<Self> {
        let file = fs.create_new_private(&path)?;
        // Ephemeral: the key lives as long as this value, the file is deleted with it.
        let cipher = FileCipher::new(0, &SecretKey::generate(rng));
        Ok(Self {
            fs: Arc::clone(fs),
            path,
            file,
            cipher,
            records: Vec::new(),
            size: 0,
            plain_size: 0,
            last: Mutex::new(None),
        })
    }

    /// Seals `bytes` as the next record. Records of at most [`SNAPSHOT_CHUNK_LEN`] keep a
    /// read to one decrypted record in memory.
    pub(crate) fn append(&mut self, mut bytes: Vec<u8>) -> io::Result<()> {
        // Each counter is used once under this key: the nonce never repeats.
        let counter = u32::try_from(self.records.len())
            .map_err(|_| io::Error::other("too many staging chunks"))?;
        let plain = bytes.len() as u64;
        self.cipher
            .seal_in_place(counter, &[], &mut bytes, 0)
            .map_err(io::Error::other)?;
        // No sync: a staging file is never needed after a crash.
        self.file.append(&bytes)?;
        self.records.push(Record {
            at: self.size,
            sealed: bytes.len(),
            plain_at: self.plain_size,
        });
        self.size += bytes.len() as u64;
        self.plain_size += plain;
        Ok(())
    }

    /// Reads, authenticates and decrypts record `index`. The counter is the record's position,
    /// so a record moved or replaced on disk fails authentication.
    fn open_record(&self, index: usize) -> io::Result<Vec<u8>> {
        let record = self.records[index];
        let mut buf = vec![0u8; record.sealed];
        self.file.read_exact_at(&mut buf, record.at)?;
        let counter = u32::try_from(index).map_err(io::Error::other)?;
        self.cipher
            .open_in_place(counter, &[], &mut buf)
            .map_err(io::Error::other)?;
        Ok(buf)
    }
}

impl File for Staging {
    fn read_exact_at(&self, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > self.plain_size)
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        while !buf.is_empty() {
            // The record holding `offset`: the last one starting at or before it.
            let index = self.records.partition_point(|r| r.plain_at <= offset) - 1;
            if last.as_ref().is_none_or(|(i, _)| *i != index) {
                *last = Some((index, self.open_record(index)?));
            }
            let Some((_, plain)) = last.as_ref() else {
                return Err(io::Error::other("staging record not loaded"));
            };
            let from =
                usize::try_from(offset - self.records[index].plain_at).map_err(io::Error::other)?;
            let n = buf.len().min(plain.len() - from);
            let (head, tail) = std::mem::take(&mut buf).split_at_mut(n);
            head.copy_from_slice(&plain[from..from + n]);
            buf = tail;
            offset += n as u64;
        }
        Ok(())
    }

    fn append(&mut self, _: &[u8]) -> io::Result<()> {
        Err(io::Error::other("a complete staging file is read-only"))
    }

    fn sync_data(&self) -> io::Result<()> {
        Ok(())
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.plain_size)
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        if let Err(e) = self.fs.remove_file(&self.path) {
            warn!(path = %self.path.display(), error = %e, "removing a snapshot staging file failed");
        }
    }
}

/// Where a spill (`Spill`) stages its bytes once they pass the threshold.
#[derive(Clone)]
pub struct SpillTo {
    /// The file system of the staging file.
    pub fs: Arc<dyn FileSystem>,
    /// Draws the staging file's ephemeral key.
    pub rng: Arc<dyn Rng>,
    /// The staging file (created; must not exist).
    pub path: PathBuf,
    /// Bytes kept in memory before the spill moves to the staging file.
    pub threshold: u64,
}

impl std::fmt::Debug for SpillTo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpillTo")
            .field("path", &self.path)
            .field("threshold", &self.threshold)
            .finish_non_exhaustive()
    }
}

/// What a finished [`Spill`] holds.
pub(crate) enum Spilled {
    /// Every byte, in memory (never more than the threshold).
    Memory(Vec<u8>),
    /// Every byte, in an encrypted staging file.
    Staged(Box<Staging>),
}

/// An append-only byte sink kept in memory up to a threshold, then moved to an encrypted
/// staging file (module docs): what it holds in memory never exceeds the threshold plus one
/// append, and once staged one record (1 MiB) plus one append.
pub(crate) struct Spill {
    to: Option<SpillTo>,
    memory: Vec<u8>,
    staging: Option<Staging>,
    len: u64,
}

impl Spill {
    /// A spill that stages to `to` past its threshold; `None`: always in memory.
    pub(crate) fn new(to: Option<SpillTo>) -> Self {
        Self {
            to,
            memory: Vec::new(),
            staging: None,
            len: 0,
        }
    }

    /// Bytes appended so far.
    pub(crate) fn len(&self) -> u64 {
        self.len
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.len += bytes.len() as u64;
        self.memory.extend_from_slice(bytes);
        if self.staging.is_none() {
            let Some(to) = self.to.as_ref().filter(|to| self.len > to.threshold) else {
                return Ok(());
            };
            self.staging = Some(Staging::create(&to.fs, &*to.rng, to.path.clone())?);
        }
        let Some(staging) = &mut self.staging else {
            return Ok(());
        };
        // Whole records only; the tail waits for more bytes or for `finish`.
        let full = self.memory.len() / SNAPSHOT_CHUNK_LEN * SNAPSHOT_CHUNK_LEN;
        for record in self.memory[..full].chunks(SNAPSHOT_CHUNK_LEN) {
            staging.append(record.to_vec())?;
        }
        self.memory.drain(..full);
        Ok(())
    }

    pub(crate) fn finish(mut self) -> io::Result<Spilled> {
        let Some(mut staging) = self.staging.take() else {
            return Ok(Spilled::Memory(self.memory));
        };
        if !self.memory.is_empty() {
            staging.append(std::mem::take(&mut self.memory))?;
        }
        Ok(Spilled::Staged(Box::new(staging)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use std::path::Path;

    use rustegon_sim::{SimFileSystem, workload::rng::SimRng};
    use rustegon_sim_api::OpenMode;

    use super::*;

    /// Past its threshold a spill moves to an encrypted staging file: the bytes come back
    /// whole, no plaintext reaches the disk, and the file is gone once dropped. Below it nothing
    /// touches the disk.
    #[test]
    fn fr_rep_001_spill_stages_encrypted_past_the_threshold() {
        let fs: Arc<dyn FileSystem> = Arc::new(SimFileSystem::new());
        fs.create_dir_all(Path::new("/out")).unwrap();
        let to = SpillTo {
            fs: Arc::clone(&fs),
            rng: Arc::new(SimRng::new(3)),
            path: PathBuf::from("/out/1.snap"),
            threshold: 100_000,
        };
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
        let mut spill = Spill::new(Some(to.clone()));
        for piece in data.chunks(4099) {
            spill.append(piece).unwrap();
            // Memory: at most the threshold plus one append before staging, one record after.
            assert!(spill.memory.len() <= SNAPSHOT_CHUNK_LEN.max(100_000) + 4099);
        }
        assert_eq!(spill.len(), data.len() as u64);
        let Spilled::Staged(staged) = spill.finish().unwrap() else {
            panic!("past the threshold");
        };
        let file = fs.open(Path::new("/out/1.snap"), OpenMode::Read).unwrap();
        let mut disk = vec![0u8; usize::try_from(file.size().unwrap()).unwrap()];
        file.read_exact_at(&mut disk, 0).unwrap();
        assert!(
            !disk.windows(64).any(|w| data.windows(64).next() == Some(w)),
            "plaintext on disk"
        );
        let mut back = vec![0u8; data.len()];
        for (i, piece) in back.chunks_mut(777_777).enumerate() {
            staged.read_exact_at(piece, i as u64 * 777_777).unwrap();
        }
        assert_eq!(back, data);
        drop(staged);
        assert_eq!(
            fs.read_dir(Path::new("/out")).unwrap(),
            Vec::<PathBuf>::new()
        );

        let mut small = Spill::new(Some(to));
        small.append(&data[..100_000]).unwrap();
        assert_eq!(
            fs.read_dir(Path::new("/out")).unwrap(),
            Vec::<PathBuf>::new()
        );
        let Spilled::Memory(bytes) = small.finish().unwrap() else {
            panic!("below the threshold");
        };
        assert_eq!(bytes, data[..100_000]);
    }
}
