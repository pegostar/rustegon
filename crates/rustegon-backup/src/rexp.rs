// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Export files `rexp` v1 of cluster backups (PD-757, DEC-047; backup-restore.md "Cluster backup
//! format v2 and cluster restore" §3): the keys of one collection span at T, or of a part of it.
//!
//! ```text
//! header   magic "RGXP" ‖ version u8 = 1 ‖ flags u8 (bit 0 encrypted, bit 1 incremental)
//!          ‖ file_number u64
//! block*   stored_len u32 (> 0) ‖ stored
//!          stored = zstd(level 3, checksum on) of entries; encrypted: AES-256-GCM under the
//!          backup DEK, nonce (file_number, block index), aad = header ‖ block index u32, ‖ tag
//! end      stored_len u32 = 0 ‖ entries u64 ‖ blocks u32
//! entry    key bytes ‖ kind u8 (0 put, 1 delete) ‖ value bytes (put only)
//! ```
//! Big endian; `bytes` = `len u32 ‖ bytes`. Keys are strictly ascending across the whole file:
//! the restore applies them in order, and a reordered or duplicated block is caught as corrupt
//! even when every AEAD tag verifies (the tag binds a block to its index, not to its neighbours).

use rustegon_storage::encryption::{FileCipher, SecretKey};

use crate::error::{BackupError, Result};

/// Format version this build writes and the newest it reads.
pub const REXP_VERSION: u8 = 1;
/// Uncompressed bytes of entries after which the writer closes a block.
pub const BLOCK_BYTES: usize = 1 << 20;
/// Largest uncompressed block the reader accepts: a block holds at least one entry, and one
/// entry can be a 16 MiB document with its key, so this is far above [`BLOCK_BYTES`].
const MAX_BLOCK_BYTES: usize = 64 << 20;
const MAGIC: &[u8; 4] = b"RGXP";
const HEADER_LEN: usize = 14;
const FLAG_ENCRYPTED: u8 = 1;
const FLAG_INCREMENTAL: u8 = 2;
const ZSTD_LEVEL: i32 = 3;
const KIND_PUT: u8 = 0;
const KIND_DELETE: u8 = 1;

/// One exported key: its value at T, or `None` for a delete (incremental exports only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RexpEntry {
    /// The logical key as stored (no MVCC suffix).
    pub key: Vec<u8>,
    /// The visible value at T; `None` when the key was deleted since the base backup.
    pub value: Option<Vec<u8>>,
}

/// What a finished file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RexpSummary {
    /// Entries written.
    pub entries: u64,
    /// Deletes among them.
    pub deletes: u64,
    /// Blocks written.
    pub blocks: u32,
}

/// Writes one `rexp` file into memory.
///
/// shortcut: the whole file is built in a `Vec` (a part is at most `backup.export_part_bytes`,
/// 64 MiB of entries, less once compressed); stream into the destination if parts grow.
pub struct RexpWriter {
    out: Vec<u8>,
    header: [u8; HEADER_LEN],
    cipher: Option<FileCipher>,
    compressor: zstd::bulk::Compressor<'static>,
    block: Vec<u8>,
    last_key: Option<Vec<u8>>,
    entry_bytes: u64,
    summary: RexpSummary,
}

impl std::fmt::Debug for RexpWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RexpWriter")
            .field("summary", &self.summary)
            .field("entry_bytes", &self.entry_bytes)
            .finish_non_exhaustive()
    }
}

fn internal(what: &str, e: impl std::fmt::Display) -> BackupError {
    BackupError::Internal(format!("rexp {what}: {e}"))
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| internal("entry", "longer than 4 GiB"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn block_aad(header: &[u8; HEADER_LEN], index: u32) -> [u8; HEADER_LEN + 4] {
    let mut aad = [0u8; HEADER_LEN + 4];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..].copy_from_slice(&index.to_be_bytes());
    aad
}

impl RexpWriter {
    /// A file numbered `file_number` (unique within its backup: it is the nonce domain of the
    /// backup DEK), encrypted when `dek` is given, flagged incremental when `incremental`.
    ///
    /// # Errors
    /// [`BackupError::Internal`] if the compressor cannot be set up.
    pub fn new(file_number: u64, dek: Option<&SecretKey>, incremental: bool) -> Result<Self> {
        let mut flags = 0;
        if dek.is_some() {
            flags |= FLAG_ENCRYPTED;
        }
        if incremental {
            flags |= FLAG_INCREMENTAL;
        }
        let mut header = [0u8; HEADER_LEN];
        header[..4].copy_from_slice(MAGIC);
        header[4] = REXP_VERSION;
        header[5] = flags;
        header[6..].copy_from_slice(&file_number.to_be_bytes());
        let mut compressor =
            zstd::bulk::Compressor::new(ZSTD_LEVEL).map_err(|e| internal("compressor", e))?;
        compressor
            .include_checksum(true)
            .map_err(|e| internal("compressor", e))?;
        Ok(Self {
            out: header.to_vec(),
            header,
            cipher: dek.map(|k| FileCipher::new(file_number, k)),
            compressor,
            block: Vec::new(),
            last_key: None,
            entry_bytes: 0,
            summary: RexpSummary {
                entries: 0,
                deletes: 0,
                blocks: 0,
            },
        })
    }

    /// Appends `key` with `value` (`None`: a delete). Keys must be strictly ascending.
    ///
    /// # Errors
    /// [`BackupError::Internal`] for a key not above the previous one, a delete in a full export
    /// or an oversized entry.
    pub fn push(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        if self.last_key.as_deref().is_some_and(|last| key <= last) {
            return Err(internal("push", "keys out of order"));
        }
        if value.is_none() && self.header[5] & FLAG_INCREMENTAL == 0 {
            return Err(internal("push", "a delete in a full export"));
        }
        let start = self.block.len();
        put_bytes(&mut self.block, key)?;
        if let Some(v) = value {
            self.block.push(KIND_PUT);
            put_bytes(&mut self.block, v)?;
        } else {
            self.block.push(KIND_DELETE);
            self.summary.deletes += 1;
        }
        self.entry_bytes += (self.block.len() - start) as u64;
        self.summary.entries += 1;
        self.last_key = Some(key.to_vec());
        if self.block.len() >= BLOCK_BYTES {
            self.flush_block()?;
        }
        Ok(())
    }

    /// Uncompressed bytes of the entries pushed so far (the caller ends a part on it).
    #[must_use]
    pub fn entry_bytes(&self) -> u64 {
        self.entry_bytes
    }

    fn flush_block(&mut self) -> Result<()> {
        if self.block.is_empty() {
            return Ok(());
        }
        let index = self.summary.blocks;
        let mut stored = self
            .compressor
            .compress(&self.block)
            .map_err(|e| internal("compress", e))?;
        if let Some(cipher) = &self.cipher {
            cipher
                .seal_in_place(index, &block_aad(&self.header, index), &mut stored, 0)
                .map_err(|e| internal("seal", e))?;
        }
        put_bytes(&mut self.out, &stored)?;
        self.block.clear();
        self.summary.blocks = index
            .checked_add(1)
            .ok_or_else(|| internal("block", "more than 2^32 blocks"))?;
        Ok(())
    }

    /// Closes the file: the last block, then the end marker.
    ///
    /// # Errors
    /// As [`Self::push`].
    pub fn finish(mut self) -> Result<(Vec<u8>, RexpSummary)> {
        self.flush_block()?;
        self.out.extend_from_slice(&0u32.to_be_bytes());
        self.out
            .extend_from_slice(&self.summary.entries.to_be_bytes());
        self.out
            .extend_from_slice(&self.summary.blocks.to_be_bytes());
        Ok((self.out, self.summary))
    }
}

/// A decoded `rexp` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RexpFile {
    /// Whether the file is an incremental export (may hold deletes).
    pub incremental: bool,
    /// The file number of its header.
    pub file_number: u64,
    /// Every entry, in key order.
    pub entries: Vec<RexpEntry>,
}

/// Bounds-checked reads over a byte slice; every failure is the same corruption.
struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)?.try_into().ok().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8)?.try_into().ok().map(u64::from_be_bytes)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

/// Decodes and checks the `rexp` file `bytes` (`path` of backup `id`, for errors) whose keys
/// must all lie in `[span_start, span_end)`; `dek` decrypts an encrypted file.
///
/// shortcut: decodes the whole file into memory (a part holds at most 64 MiB of entries);
/// iterate block by block if parts grow.
///
/// # Errors
/// [`BackupError::UnsupportedFormat`] for a newer version; [`BackupError::Corrupt`] for a bad
/// magic, flags, length, AEAD tag, zstd frame, entry, a key out of order or outside the span, an
/// encrypted file without a key (or the reverse), a delete in a full export, or end counts that
/// do not match.
pub fn decode(
    bytes: &[u8],
    dek: Option<&SecretKey>,
    span_start: &[u8],
    span_end: &[u8],
    id: &str,
    path: &str,
) -> Result<RexpFile> {
    let corrupt = |reason: &str| BackupError::corrupt(id, path, format!("rexp: {reason}"));
    let mut cur = Cursor { bytes, pos: 0 };
    let header: [u8; HEADER_LEN] = cur
        .take(HEADER_LEN)
        .and_then(|h| h.try_into().ok())
        .ok_or_else(|| corrupt("shorter than its header"))?;
    if &header[..4] != MAGIC {
        return Err(corrupt("bad magic"));
    }
    match header[4] {
        0 => return Err(corrupt("version 0 does not exist")),
        v if v > REXP_VERSION => {
            return Err(BackupError::UnsupportedFormat {
                found: u64::from(v),
                supported: u32::from(REXP_VERSION),
            });
        }
        _ => {}
    }
    let flags = header[5];
    if flags & !(FLAG_ENCRYPTED | FLAG_INCREMENTAL) != 0 {
        return Err(corrupt("unknown flags"));
    }
    let incremental = flags & FLAG_INCREMENTAL != 0;
    let mut number = [0u8; 8];
    number.copy_from_slice(&header[6..]);
    let file_number = u64::from_be_bytes(number);
    let cipher = match (flags & FLAG_ENCRYPTED != 0, dek) {
        (true, Some(k)) => Some(FileCipher::new(file_number, k)),
        (false, None) => None,
        (true, None) => return Err(corrupt("encrypted, but the backup has no key")),
        (false, Some(_)) => return Err(corrupt("plaintext in an encrypted backup")),
    };
    let mut entries: Vec<RexpEntry> = Vec::new();
    let mut blocks: u32 = 0;
    loop {
        let len = cur.u32().ok_or_else(|| corrupt("truncated"))?;
        if len == 0 {
            break;
        }
        let stored = usize::try_from(len)
            .ok()
            .and_then(|n| cur.take(n))
            .ok_or_else(|| corrupt("truncated block"))?;
        let mut stored = stored.to_vec();
        if let Some(cipher) = &cipher {
            cipher
                .open_in_place(blocks, &block_aad(&header, blocks), &mut stored)
                .map_err(|_| corrupt("block authentication failed"))?;
        }
        let plain = zstd::bulk::decompress(&stored, MAX_BLOCK_BYTES)
            .map_err(|e| corrupt(&format!("block {blocks}: {e}")))?;
        if plain.is_empty() {
            return Err(corrupt("empty block"));
        }
        let mut b = Cursor {
            bytes: &plain,
            pos: 0,
        };
        while !b.done() {
            let bad = || corrupt(&format!("malformed entry in block {blocks}"));
            let key = b.bytes().ok_or_else(bad)?;
            let value = match b.u8().ok_or_else(bad)? {
                KIND_PUT => Some(b.bytes().ok_or_else(bad)?.to_vec()),
                KIND_DELETE if incremental => None,
                KIND_DELETE => return Err(corrupt("a delete in a full export")),
                _ => return Err(bad()),
            };
            if key < span_start || key >= span_end {
                return Err(corrupt("key outside the file's span"));
            }
            if entries
                .last()
                .is_some_and(|last| key <= last.key.as_slice())
            {
                return Err(corrupt("keys out of order"));
            }
            entries.push(RexpEntry {
                key: key.to_vec(),
                value,
            });
        }
        blocks = blocks
            .checked_add(1)
            .ok_or_else(|| corrupt("too many blocks"))?;
    }
    let (Some(count), Some(block_count)) = (cur.u64(), cur.u32()) else {
        return Err(corrupt("truncated end marker"));
    };
    if !cur.done() {
        return Err(corrupt("data after the end marker"));
    }
    if count != entries.len() as u64 || block_count != blocks {
        return Err(corrupt("end marker counts do not match"));
    }
    Ok(RexpFile {
        incremental,
        file_number,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use rustegon_common::ErrorCode;

    use super::*;

    const START: &[u8] = b"\x03\x00a";
    const END: &[u8] = b"\x03\x00b";

    fn key(i: u32) -> Vec<u8> {
        let mut k = START.to_vec();
        k.extend_from_slice(&i.to_be_bytes());
        k
    }

    fn write(dek: Option<&SecretKey>, incremental: bool, n: u32) -> Vec<u8> {
        let mut w = RexpWriter::new(7, dek, incremental).unwrap();
        for i in 0..n {
            let value = if incremental && i % 3 == 0 {
                None
            } else {
                Some(vec![
                    u8::try_from(i % 251).unwrap();
                    (i as usize % 50) * 1000
                ])
            };
            w.push(&key(i), value.as_deref()).unwrap();
        }
        w.finish().unwrap().0
    }

    fn read(bytes: &[u8], dek: Option<&SecretKey>) -> Result<RexpFile> {
        decode(bytes, dek, START, END, "id", "data/1/2-000000.rexp")
    }

    #[test]
    fn pd_757_rexp_round_trips_plain_and_encrypted_over_many_blocks() {
        let dek = SecretKey::from_bytes([9; 32]);
        for (dek, incremental) in [(None, false), (Some(&dek), false), (Some(&dek), true)] {
            let bytes = write(dek, incremental, 300);
            let file = read(&bytes, dek).unwrap();
            assert_eq!(file.entries.len(), 300);
            assert_eq!(file.incremental, incremental);
            assert_eq!(file.file_number, 7);
            for (i, e) in file.entries.iter().enumerate() {
                assert_eq!(e.key, key(u32::try_from(i).unwrap()));
                assert_eq!(e.value.is_none(), incremental && i % 3 == 0);
            }
            // 300 entries of up to 49 kB span several 1 MiB blocks.
            let blocks = u32::from_be_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
            assert!(blocks > 3, "{blocks}");
        }
    }

    #[test]
    fn pd_757_rexp_damage_is_corrupt_and_a_newer_version_unsupported() {
        let dek = SecretKey::from_bytes([9; 32]);
        let good = write(Some(&dek), false, 300);
        let code = |b: &[u8], k: Option<&SecretKey>| read(b, k).unwrap_err().code();
        // A flipped byte in every region: magic, flags, file number, a block, the end marker.
        for at in [0, 5, 6, 20, good.len() / 2, good.len() - 1] {
            let mut b = good.clone();
            b[at] ^= 1;
            assert!(read(&b, Some(&dek)).is_err(), "byte {at}");
        }
        assert_eq!(
            code(&good[..good.len() - 3], Some(&dek)),
            ErrorCode::StorageCorruption
        );
        assert_eq!(code(&good, None), ErrorCode::StorageCorruption);
        assert_eq!(
            code(&good, Some(&SecretKey::from_bytes([8; 32]))),
            ErrorCode::StorageCorruption
        );
        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(code(&extra, Some(&dek)), ErrorCode::StorageCorruption);
        let mut newer = good.clone();
        newer[4] = REXP_VERSION + 1;
        assert_eq!(code(&newer, Some(&dek)), ErrorCode::VersionIncompatible);
        // Keys outside the span.
        let plain = write(None, false, 3);
        assert!(decode(&plain, None, &key(1), END, "id", "p").is_err());
        assert!(decode(&plain, None, START, &key(2), "id", "p").is_err());
        assert!(decode(&plain, None, START, END, "id", "p").is_ok());
    }

    #[test]
    fn pd_757_rexp_swapped_blocks_are_refused_even_with_valid_frames() {
        // Two plaintext blocks swapped keep valid zstd frames: only the key order catches it.
        let mut w = RexpWriter::new(1, None, false).unwrap();
        let big = vec![0u8; BLOCK_BYTES];
        w.push(&key(0), Some(&big)).unwrap();
        w.push(&key(1), Some(&big)).unwrap();
        let (bytes, summary) = w.finish().unwrap();
        assert_eq!(summary.blocks, 2);
        let mut cur = Cursor {
            bytes: &bytes,
            pos: HEADER_LEN,
        };
        let a = cur.bytes().unwrap().len() + 4;
        let b = cur.bytes().unwrap().len() + 4;
        let mut swapped = bytes[..HEADER_LEN].to_vec();
        swapped.extend_from_slice(&bytes[HEADER_LEN + a..HEADER_LEN + a + b]);
        swapped.extend_from_slice(&bytes[HEADER_LEN..HEADER_LEN + a]);
        swapped.extend_from_slice(&bytes[HEADER_LEN + a + b..]);
        assert_ne!(swapped, bytes);
        assert_eq!(
            read(&swapped, None).unwrap_err().code(),
            ErrorCode::StorageCorruption
        );
    }

    #[test]
    fn pd_757_rexp_writer_refuses_disorder_and_deletes_in_a_full_export() {
        let mut w = RexpWriter::new(1, None, false).unwrap();
        w.push(&key(2), Some(b"v")).unwrap();
        assert!(w.push(&key(2), Some(b"v")).is_err());
        assert!(w.push(&key(1), Some(b"v")).is_err());
        assert!(w.push(&key(3), None).is_err());
    }
}
