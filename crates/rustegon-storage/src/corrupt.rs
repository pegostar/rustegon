// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Corrupt SST blocks (NFR-REL-003, ADR-052): which keys a damaged block may have held, and when
//! a block is no longer needed.
//!
//! A block that fails its checksum, its GCM tag or its decoding, twice in a row, is recorded in
//! the store's [`CorruptBlocks`] with the user-key span the index gives it. The owner of the
//! store polls [`crate::LsmEngine::corrupt_spans`] and restores those keys from elsewhere (the
//! Raft store: a snapshot of the range). The restored data arrives as a newer range tombstone
//! over the span plus the new entries, and the damaged block stays in its old file underneath.
//!
//! **Why a hidden block may be skipped.** [`Hidden`] holds the range tombstones a reader sees.
//! When they cover every key of the block, all with a seqno above every entry of the block's
//! file, each entry of the block is deleted for that reader, whatever it was: reading the block
//! as empty gives the same result. A reader at a snapshot older than the tombstones does not
//! hold them, so it still gets the corruption error, never a silent gap.
//!
//! **A file whose own metadata is damaged** (footer, metaindex, top-level index, properties,
//! filter, range tombstones) cannot be opened: it counts as one corrupt block, at
//! [`WHOLE_FILE`], as wide as the bounds the MANIFEST holds (ADR-053 point 5). Its range
//! tombstones lie within those bounds and are older than any tombstone that hides the file, so
//! a reader that can do without the file can do without them too.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{key::SeqNo, range_del::RangeTombstone, version::FileMeta};

/// Offset standing for a whole file whose metadata is damaged (module docs).
pub const WHOLE_FILE: u64 = u64::MAX;

/// Keys a corrupt block may have held and that some read still needs: `[start, end)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorruptSpan {
    /// Number of the SST.
    pub file: u64,
    /// Offset of the block in it, or [`WHOLE_FILE`].
    pub offset: u64,
    /// First user key of the span.
    pub start: Vec<u8>,
    /// End of the span, exclusive.
    pub end: Vec<u8>,
}

/// Span of a block from the index: the last key of the block before it (`None`: the first block
/// of the file) and its own last key. A user key's versions can straddle two blocks, so the
/// previous block's last key belongs to the span.
#[derive(Debug, Clone)]
pub(crate) struct IndexSpan {
    pub(crate) after: Option<Vec<u8>>,
    pub(crate) last: Vec<u8>,
}

/// The corrupt blocks a store has met since it was opened, by `(file, offset)`.
#[derive(Debug, Default)]
pub struct CorruptBlocks {
    state: Mutex<State>,
    /// Entries of `State::found`, so that a healthy store pays one relaxed load per question.
    live: AtomicU64,
    total: AtomicU64,
}

#[derive(Debug, Default)]
struct State {
    found: BTreeMap<(u64, u64), IndexSpan>,
    /// Per block, the spans the owner declared nobody's ([`crate::LsmEngine::disown`]), as
    /// range tombstones. In memory only: they hide that corrupt block, no entry.
    disowned: BTreeMap<(u64, u64), Vec<RangeTombstone>>,
}

impl State {
    fn disowned(&self, file: u64, offset: u64) -> &[RangeTombstone] {
        self.disowned
            .get(&(file, offset))
            .map_or(&[], Vec::as_slice)
    }
}

impl CorruptBlocks {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn add(&self, file: u64, offset: u64, span: IndexSpan) {
        let mut state = self.state();
        if state.found.insert((file, offset), span).is_none() {
            self.total.fetch_add(1, Ordering::Relaxed);
        }
        self.live.store(state.found.len() as u64, Ordering::Relaxed);
    }

    /// Records that the metadata of `file` is damaged.
    pub(crate) fn add_file(&self, file: &FileMeta) {
        self.add(file.number, WHOLE_FILE, whole(file));
    }

    /// Whether the metadata of file `number` is known to be damaged.
    pub(crate) fn has_file(&self, number: u64) -> bool {
        !self.is_empty() && self.state().found.contains_key(&(number, WHOLE_FILE))
    }

    /// Whether a reader with `hidden` can do without `file`, whose metadata is damaged.
    pub(crate) fn hides_file(&self, hidden: &Hidden, file: &FileMeta) -> bool {
        self.has_file(file.number) && self.hides(hidden, file, WHOLE_FILE, &whole(file))
    }

    pub(crate) fn disown(&self, span: &CorruptSpan, seqno: SeqNo) {
        let nobodys = RangeTombstone {
            start: span.start.clone(),
            end: span.end.clone(),
            seqno,
        };
        let mut state = self.state();
        let of_block = state.disowned.entry((span.file, span.offset)).or_default();
        of_block.push(nobodys);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.live.load(Ordering::Relaxed) == 0
    }

    /// Blocks found since the store was opened (metric).
    pub(crate) fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    /// Whether a reader with `hidden` can do without the block of `file` with `span`.
    pub(crate) fn hides(
        &self,
        hidden: &Hidden,
        file: &FileMeta,
        offset: u64,
        span: &IndexSpan,
    ) -> bool {
        let state = self.state();
        hidden
            .gaps(file, span, state.disowned(file.number, offset))
            .is_empty()
    }

    /// The key spans a reader with `hidden` needs from the corrupt blocks of `files`; blocks of
    /// other files are forgotten (the file was compacted away or dropped).
    pub(crate) fn needed<'a>(
        &self,
        files: impl Iterator<Item = &'a Arc<FileMeta>>,
        hidden: &Hidden,
    ) -> Vec<CorruptSpan> {
        let files: BTreeMap<u64, &Arc<FileMeta>> = files.map(|f| (f.number, f)).collect();
        let mut state = self.state();
        state.found.retain(|(file, _), _| files.contains_key(file));
        state
            .disowned
            .retain(|(file, _), _| files.contains_key(file));
        self.live.store(state.found.len() as u64, Ordering::Relaxed);
        let mut out = Vec::new();
        for (&(file, offset), span) in &state.found {
            for (start, end) in hidden.gaps(files[&file], span, state.disowned(file, offset)) {
                out.push(CorruptSpan {
                    file,
                    offset,
                    start,
                    end,
                });
            }
        }
        out
    }
}

/// The span of a whole file.
fn whole(file: &FileMeta) -> IndexSpan {
    IndexSpan {
        after: None,
        last: file.largest.user_key().to_vec(),
    }
}

/// The range tombstones a reader sees (module docs).
#[derive(Debug, Clone)]
pub(crate) struct Hidden {
    pub(crate) memtables: Vec<RangeTombstone>,
    pub(crate) tables: Arc<[RangeTombstone]>,
    /// Tombstones above this seqno are not visible to the reader (to every reader, for a
    /// compaction: the oldest live snapshot).
    pub(crate) up_to: SeqNo,
    /// `[lower, upper)` of a reader that returns no key outside it: only the block's keys in
    /// there matter to it.
    pub(crate) within: Option<(Vec<u8>, Vec<u8>)>,
}

impl Hidden {
    /// The parts `[start, end)` of `span`, a block of `file`, whose entries the reader could
    /// still see: those no tombstone (nor `disowned`) above every entry of the file covers.
    fn gaps(
        &self,
        file: &FileMeta,
        span: &IndexSpan,
        disowned: &[RangeTombstone],
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let first = span
            .after
            .as_deref()
            .unwrap_or_else(|| file.smallest.user_key());
        // The smallest key above the block's last one: the end of the span, exclusive.
        let mut end = span.last.clone();
        end.push(0);
        let (mut reach, mut end) = (first, end.as_slice());
        if let Some((lower, upper)) = &self.within {
            reach = reach.max(lower.as_slice());
            end = end.min(upper.as_slice());
        }
        let mut over: Vec<&RangeTombstone> = self
            .memtables
            .iter()
            .chain(self.tables.iter())
            .filter(|t| t.seqno > file.largest_seqno)
            // Declared as of its seqno, entries at that seqno included (an idle store writes
            // nothing after it).
            .chain(disowned.iter().filter(|t| t.seqno >= file.largest_seqno))
            .filter(|t| t.seqno <= self.up_to)
            .collect();
        over.sort_by(|a, b| a.start.cmp(&b.start));
        // `[first, reach)` is dealt with: several ranges restored one by one cover a block that
        // straddles them together.
        let mut gaps = Vec::new();
        for t in over {
            if reach >= end {
                break;
            }
            if t.start.as_slice() > reach {
                gaps.push((reach.to_vec(), t.start.as_slice().min(end).to_vec()));
            }
            reach = reach.max(t.end.as_slice());
        }
        if reach < end {
            gaps.push((reach.to_vec(), end.to_vec()));
        }
        gaps
    }
}

/// What a compaction needs to work around corrupt blocks; empty by default.
#[derive(Debug, Clone, Default)]
pub struct CompactionRepair {
    /// Where its readers record the corrupt blocks they meet.
    pub(crate) blocks: Option<Arc<CorruptBlocks>>,
    /// The tombstones every present and future reader sees; `None` while no block is known to be
    /// corrupt, which is the normal case.
    pub(crate) hidden: Option<Arc<Hidden>>,
}

/// The files of `spans`.
pub(crate) fn files_of(spans: &[CorruptSpan]) -> BTreeSet<u64> {
    spans.iter().map(|s| s.file).collect()
}
