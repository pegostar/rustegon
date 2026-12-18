// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The filter of range fragments (query-engine.md §6, PD-750): what a leaseholder applies to the
//! rows of a `Fragment` request before answering. The transaction layer reads a fragment's span
//! exactly as a `Scan` (latch, timestamp cache over the whole span, intents and uncertainty
//! answered the same way) and only drops rows the installed filter rejects; the stages are
//! opaque here (the query layer defines them, `rustegon-query` `fragment`).
//!
//! Installed once per process by the engine: the filter is stateless (it compiles the stages it
//! receives), so every coordinator of the process shares it. Without one, or with stages it
//! cannot read, a fragment returns every row, as a `Scan` would: the gateway applies its own
//! filter in any case.
//!
//! **Budget** (increment 4b): a request reads at most [`DEFAULT_FRAGMENT_BUDGET`] keys of its
//! part (or what [`set_fragment_budget`] set); when it
//! stops before the part's end it answers `FragmentRows` with where to resume, and the
//! gateway sends the rest in further requests, checking its interrupt in between.
//!
//! **Reducing stages** (increment 2, partial aggregates): when the installed filter has a
//! [`RowReducer`] for the stages, the fragment folds every row of its part into it — read and
//! registered as above — and answers **one row with an empty key** whose value is the reducer's
//! result. No stored row has an empty key, so a gateway tells such an answer from rows (those
//! of a node that cannot reduce the stages, which it then handles as a plain scan).

use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use rustegon_mvcc::Timestamp;

/// What a fragment does with one stored row (`RowFilter`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keep {
    /// Leave it out.
    Drop,
    /// Answer it as stored.
    Row,
    /// Answer this value in its place (a projected document, PD-750 increment 4).
    Trimmed(Vec<u8>),
}

/// Rows read by fragments and where to resume when one paused at its budget
/// (`crate::Txn::scan_filtered`).
pub type PausedRows = (Vec<(Vec<u8>, bytes::Bytes)>, Option<Vec<u8>>);

/// A row filter prepared from a fragment's stages, applied to each stored value.
pub type RowFilter = Box<dyn Fn(&[u8]) -> Keep + Send>;

/// Folds the rows of a fragment's part into one answer (module docs, "Reducing stages").
pub trait RowReducer {
    /// Folds the stored row `key` → `value`; `false`: the reducer needs no more rows.
    fn add(&mut self, key: &[u8], value: &[u8]) -> bool;
    /// The answer.
    fn finish(self: Box<Self>) -> Vec<u8>;
}

/// Prepares the row predicate of a fragment's stages (module docs).
pub trait FragmentFilter: Send + Sync {
    /// The filter of `stages` for a read at `read_ts`, `None` when it cannot read them (every
    /// row is kept).
    fn prepare(&self, stages: &[u8], read_ts: Timestamp) -> Option<RowFilter>;

    /// The reducer of `stages` for a read at `read_ts`, `None` when they are not reducing
    /// stages this process can read.
    fn reducer(&self, stages: &[u8], read_ts: Timestamp) -> Option<Box<dyn RowReducer>> {
        let _ = (stages, read_ts);
        None
    }
}

static FILTER: OnceLock<Arc<dyn FragmentFilter>> = OnceLock::new();

/// Installs the process's fragment filter; a second call is ignored.
pub fn install_fragment_filter(filter: Arc<dyn FragmentFilter>) {
    let _ = FILTER.set(filter);
}

static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Rows fragments of this process dropped so far (tests and diagnostics: the evidence that a
/// filter was pushed, not only that results were right).
#[must_use]
pub fn rows_dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

pub(crate) fn count_dropped(n: u64) {
    DROPPED.fetch_add(n, Ordering::Relaxed);
}

/// The installed filter for `stages` at `read_ts`, if any.
pub(crate) fn prepare(stages: &[u8], read_ts: Timestamp) -> Option<RowFilter> {
    FILTER.get()?.prepare(stages, read_ts)
}

/// The installed filter's reducer for `stages`, if any.
pub(crate) fn reducer(stages: &[u8], read_ts: Timestamp) -> Option<Box<dyn RowReducer>> {
    FILTER.get()?.reducer(stages, read_ts)
}

/// Stored keys one fragment request reads at most before it answers what it has with where to
/// resume (TC-QL-008, PD-750 increment 4b): the gateway checks its interrupt between requests,
/// so a cancel stops the fragments within one budget's work.
pub const DEFAULT_FRAGMENT_BUDGET: usize = 4096;

static BUDGET: AtomicUsize = AtomicUsize::new(DEFAULT_FRAGMENT_BUDGET);

/// Sets the keys one fragment request reads at most in this process (at least 1); tests use a
/// small budget to make every collection span several requests.
pub fn set_fragment_budget(keys: usize) {
    BUDGET.store(keys.max(1), Ordering::Relaxed);
}

pub(crate) fn budget() -> usize {
    BUDGET.load(Ordering::Relaxed)
}

static TRIMMED: AtomicU64 = AtomicU64::new(0);

/// Rows fragments of this process answered projected (tests and diagnostics).
#[must_use]
pub fn rows_trimmed() -> u64 {
    TRIMMED.load(Ordering::Relaxed)
}

pub(crate) fn count_trimmed() {
    TRIMMED.fetch_add(1, Ordering::Relaxed);
}

static REDUCED: AtomicU64 = AtomicU64::new(0);

/// Parts fragments of this process answered with a reducer (tests and diagnostics).
#[must_use]
pub fn parts_reduced() -> u64 {
    REDUCED.load(Ordering::Relaxed)
}

pub(crate) fn count_reduced() {
    REDUCED.fetch_add(1, Ordering::Relaxed);
}
