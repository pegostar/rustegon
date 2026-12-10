// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Spill files of blocking stages (FR-AGG-002, TC-AGG-010; query-language.md §7.1 "Memory";
//! query-engine.md §5): sorted runs written when a stage holds more than
//! [`ExecOptions::memory_limit`](super::ExecOptions::memory_limit), and their k-way merge.
//!
//! **Files.** One file per run, `run-<n>.tmp` in [`SpillConfig`]'s directory, written once and
//! read through the handle it was written with — once, or again from its start for each
//! sub-pipeline of a `FACET` ([`RunReader::rewind`]). A run is removed when its reader is
//! dropped — at the end of the merge, or with the operator on an error, a cancellation or a
//! closed cursor. Nothing is synced: the files do not survive the query, and the owner of the
//! directory empties it at start-up (a crash leaves them behind).
//!
//! **Format** (temporary, not a persisted format: it is never read by another process or
//! version). A run is a sequence of records, each `u64` little-endian length + payload; the
//! payload is defined by the stage ([`put_val`] and friends). Values use their own framing
//! rather than `RDoc`, whose limits (16 MiB, 100 levels, field-name rules) apply to stored
//! documents and not to the rows of a pipeline.

use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::{
    Document, Value,
    rdoc::{decode_value, encode_value},
};
use rustegon_sim_api::{File, FileSystem, OpenMode};

use crate::expr::Val;

/// Bytes buffered per run, written or read (one `append` / positional read per buffer).
const BUFFER: usize = 64 << 10;

/// Where blocking stages may write their runs.
#[derive(Clone)]
pub struct SpillConfig {
    fs: Arc<dyn FileSystem>,
    dir: PathBuf,
    /// Number of the next run file; shared by the clones, so names never collide.
    next: Arc<AtomicU64>,
}

impl std::fmt::Debug for SpillConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpillConfig")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

impl SpillConfig {
    /// Runs go to `dir` on `fs` (created on the first spill). The directory must be used by
    /// this configuration and its clones only.
    #[must_use]
    pub fn new(fs: Arc<dyn FileSystem>, dir: impl Into<PathBuf>) -> Self {
        Self {
            fs,
            dir: dir.into(),
            next: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The spill directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

fn io_error(path: &Path, e: &io::Error) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("query spill file {}: {e}", path.display()),
    )
}

fn corrupt() -> Error {
    crate::error::internal("corrupt query spill record")
}

/// Removes the run file when dropped.
struct Remove {
    fs: Arc<dyn FileSystem>,
    path: PathBuf,
}

impl Drop for Remove {
    fn drop(&mut self) {
        // Best effort: a file that cannot be removed now goes with the directory's clean-up at
        // start-up.
        let _ = self.fs.remove_file(&self.path);
    }
}

/// A run being written.
pub(super) struct RunWriter {
    // Declared before `guard`: the handle is closed before the file is removed.
    file: Box<dyn File>,
    guard: Remove,
    buf: Vec<u8>,
    size: u64,
}

impl RunWriter {
    /// A new, empty run file.
    pub(super) fn create(cfg: &SpillConfig) -> Result<Self, Error> {
        cfg.fs
            .create_dir_all(&cfg.dir)
            .map_err(|e| io_error(&cfg.dir, &e))?;
        // Relaxed: the counter only makes names distinct.
        let n = cfg.next.fetch_add(1, Ordering::Relaxed);
        let path = cfg.dir.join(format!("run-{n:08}.tmp"));
        let file = cfg
            .fs
            .open(&path, OpenMode::CreateNew)
            .map_err(|e| io_error(&path, &e))?;
        Ok(Self {
            file,
            guard: Remove {
                fs: Arc::clone(&cfg.fs),
                path,
            },
            buf: Vec::new(),
            size: 0,
        })
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.file
            .append(&self.buf)
            .map_err(|e| io_error(&self.guard.path, &e))?;
        self.size += self.buf.len() as u64;
        self.buf.clear();
        Ok(())
    }

    /// Appends one record.
    pub(super) fn push(&mut self, record: &[u8]) -> Result<(), Error> {
        self.buf
            .extend_from_slice(&(record.len() as u64).to_le_bytes());
        self.buf.extend_from_slice(record);
        if self.buf.len() >= BUFFER {
            self.flush()?;
        }
        Ok(())
    }

    /// Ends the run and reads it from its start.
    pub(super) fn finish(mut self) -> Result<RunReader, Error> {
        self.flush()?;
        Ok(RunReader {
            file: self.file,
            guard: self.guard,
            at: 0,
            size: self.size,
            buf: Vec::new(),
            pos: 0,
        })
    }
}

/// A finished run read record by record; dropping it removes the file.
pub(super) struct RunReader {
    file: Box<dyn File>,
    guard: Remove,
    /// File offset of the next buffer.
    at: u64,
    size: u64,
    buf: Vec<u8>,
    pos: usize,
}

impl RunReader {
    fn read(&mut self, mut out: &mut [u8]) -> Result<(), Error> {
        while !out.is_empty() {
            if self.pos == self.buf.len() {
                let left = usize::try_from(self.size - self.at).unwrap_or(usize::MAX);
                if left == 0 {
                    return Err(corrupt());
                }
                self.buf.resize(left.min(BUFFER), 0);
                self.file
                    .read_exact_at(&mut self.buf, self.at)
                    .map_err(|e| io_error(&self.guard.path, &e))?;
                self.at += self.buf.len() as u64;
                self.pos = 0;
            }
            let n = out.len().min(self.buf.len() - self.pos);
            let (head, tail) = out.split_at_mut(n);
            head.copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            out = tail;
        }
        Ok(())
    }

    /// Starts reading the run again from its first record.
    pub(super) fn rewind(&mut self) {
        self.at = 0;
        self.buf.clear();
        self.pos = 0;
    }

    /// The next record, `None` at the end of the run.
    pub(super) fn next(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.pos == self.buf.len() && self.at == self.size {
            return Ok(None);
        }
        let mut len = [0u8; 8];
        self.read(&mut len)?;
        let len = usize::try_from(u64::from_le_bytes(len)).map_err(|_| corrupt())?;
        let mut record = vec![0; len];
        self.read(&mut record)?;
        Ok(Some(record))
    }
}

/// K-way merge of runs whose records decode to `T` in ascending order. Equal items come out
/// in run order, so a merge of runs written in input order is stable.
// shortcut: every run is open at once (one buffered record each); merge in several passes if
// inputs thousands of times the stage memory limit must be sorted.
pub(super) struct Merger<T> {
    runs: Vec<RunReader>,
    heap: BinaryHeap<Reverse<(T, usize)>>,
}

impl<T: Ord> Merger<T> {
    /// Starts the merge: reads the first record of every run.
    pub(super) fn new(
        runs: Vec<RunReader>,
        decode: impl Fn(&[u8]) -> Result<T, Error>,
    ) -> Result<Self, Error> {
        let mut m = Self {
            heap: BinaryHeap::with_capacity(runs.len()),
            runs,
        };
        for run in 0..m.runs.len() {
            m.advance(run, &decode)?;
        }
        Ok(m)
    }

    fn advance(
        &mut self,
        run: usize,
        decode: impl Fn(&[u8]) -> Result<T, Error>,
    ) -> Result<(), Error> {
        if let Some(Some(record)) = self.runs.get_mut(run).map(RunReader::next).transpose()? {
            self.heap.push(Reverse((decode(&record)?, run)));
        }
        Ok(())
    }

    /// The smallest item not returned yet.
    pub(super) fn peek(&self) -> Option<&T> {
        self.heap.peek().map(|Reverse((item, _))| item)
    }

    /// The next item and the index of its run; `None` at the end, when the files are removed.
    pub(super) fn next(
        &mut self,
        decode: impl Fn(&[u8]) -> Result<T, Error>,
    ) -> Result<Option<(T, usize)>, Error> {
        let Some(Reverse((item, run))) = self.heap.pop() else {
            self.runs.clear();
            return Ok(None);
        };
        self.advance(run, decode)?;
        Ok(Some((item, run)))
    }
}

// ---------------------------------------------------------------------------------------------
// Record payloads

const SCALAR: u8 = 0;
const STRING: u8 = 1;
const BINARY: u8 = 2;
const ARRAY: u8 = 3;
const OBJECT: u8 = 4;
const VECTOR: u8 = 5;

/// LEB128.
pub(super) fn put_uint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n.to_le_bytes()[0] | 0x80);
        n >>= 7;
    }
    out.push(n.to_le_bytes()[0]);
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_uint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Appends `v`, exactly (types, field order, decimal representation).
pub(super) fn put_value(out: &mut Vec<u8>, v: &Value) -> Result<(), Error> {
    match v {
        Value::String(s) => {
            out.push(STRING);
            put_bytes(out, s.as_bytes());
        }
        Value::Binary { subtype, data } => {
            out.extend_from_slice(&[BINARY, *subtype]);
            put_bytes(out, data);
        }
        Value::Array(items) => {
            out.push(ARRAY);
            put_uint(out, items.len() as u64);
            for item in items {
                put_value(out, item)?;
            }
        }
        Value::Object(d) => {
            out.push(OBJECT);
            put_uint(out, d.len() as u64);
            for (name, value) in d.iter() {
                put_bytes(out, name.as_bytes());
                put_value(out, value)?;
            }
        }
        Value::VectorF32(x) => {
            out.push(VECTOR);
            put_uint(out, x.len() as u64);
            for f in x {
                out.extend_from_slice(&f.to_bits().to_le_bytes());
            }
        }
        // Fixed-size scalars: the `RDoc` value encoding has no limit that could refuse them.
        scalar => {
            out.push(SCALAR);
            put_bytes(out, &encode_value(scalar)?);
        }
    }
    Ok(())
}

/// Appends a value that may be `missing`.
pub(super) fn put_val(out: &mut Vec<u8>, v: &Val) -> Result<(), Error> {
    match v {
        None => out.push(0),
        Some(v) => {
            out.push(1);
            put_value(out, v)?;
        }
    }
    Ok(())
}

/// Reads a record payload front to back.
pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(corrupt());
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes(N)?.try_into().map_err(|_| corrupt())
    }

    pub(super) fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_le_bytes(self.array()?))
    }

    pub(super) fn uint(&mut self) -> Result<u64, Error> {
        let mut n = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            n |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(n);
            }
        }
        Err(corrupt())
    }

    /// A count or length (bounded by the bytes left, so a corrupt one cannot allocate much).
    pub(super) fn len(&mut self) -> Result<usize, Error> {
        usize::try_from(self.uint()?)
            .ok()
            .filter(|n| *n <= self.0.len())
            .ok_or_else(corrupt)
    }

    fn string(&mut self) -> Result<String, Error> {
        let n = self.len()?;
        String::from_utf8(self.bytes(n)?.to_vec()).map_err(|_| corrupt())
    }

    pub(super) fn value(&mut self) -> Result<Value, Error> {
        Ok(match self.u8()? {
            SCALAR => {
                let n = self.len()?;
                decode_value(self.bytes(n)?)?
            }
            STRING => Value::String(self.string()?),
            BINARY => {
                let subtype = self.u8()?;
                let n = self.len()?;
                Value::Binary {
                    subtype,
                    data: self.bytes(n)?.to_vec(),
                }
            }
            ARRAY => {
                let n = self.len()?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.value()?);
                }
                Value::Array(items)
            }
            OBJECT => {
                let mut d = Document::new();
                for _ in 0..self.len()? {
                    let name = self.string()?;
                    d.insert(name, self.value()?);
                }
                Value::Object(d)
            }
            VECTOR => {
                let n = self.len()?;
                let mut x = Vec::with_capacity(n);
                for _ in 0..n {
                    x.push(f32::from_bits(u32::from_le_bytes(self.array()?)));
                }
                Value::VectorF32(x)
            }
            _ => return Err(corrupt()),
        })
    }

    pub(super) fn val(&mut self) -> Result<Val, Error> {
        Ok(match self.u8()? {
            0 => None,
            _ => Some(self.value()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use rustegon_doc::decimal::Decimal128;

    use super::*;

    #[test]
    fn tc_agg_010_spill_values_round_trip_exactly() {
        // Field order, numeric types, decimal representation, -0.0 and names RDoc refuses.
        let mut inner = Document::new();
        inner.insert("$x.y", Value::Array(Vec::new()));
        inner.insert("", Value::VectorF32(vec![1.5, -2.0]));
        let mut d = Document::new();
        d.insert("b", Value::Float64(-0.0));
        d.insert("a", Value::Decimal(Decimal128::parse("1.00").unwrap()));
        d.insert("i", Value::Int64(i64::MIN));
        d.insert("o", Value::Object(inner));
        d.insert(
            "bin",
            Value::Binary {
                subtype: 0x80,
                data: vec![0, 1, 2],
            },
        );
        d.insert("s", Value::String("x".repeat(300)));
        let v = Value::Array(vec![Value::Object(d), Value::Null, Value::Bool(true)]);
        let mut buf = Vec::new();
        put_val(&mut buf, &Some(v.clone())).unwrap();
        put_val(&mut buf, &None).unwrap();
        put_uint(&mut buf, u64::MAX);
        let mut r = Reader(&buf);
        // `Value` equality follows the data-model order (1 = 1.0): compare the debug text.
        assert_eq!(format!("{:?}", r.val().unwrap()), format!("{:?}", Some(v)));
        assert_eq!(r.val().unwrap(), None);
        assert_eq!(r.uint().unwrap(), u64::MAX);
        assert_eq!(r.0, [0u8; 0]);
        assert!(Reader(&buf[..40]).val().is_err());
    }
}
