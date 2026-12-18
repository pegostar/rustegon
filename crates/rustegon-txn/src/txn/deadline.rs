// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Commit deadlines (ADR-046 point 2): the bound a schema lease puts on the commit timestamps
//! of the transactions acting under a cached descriptor version.
//!
//! A cell is shared between a cache entry and every transaction using it: the cache raises it
//! when a background read shows the version still current, and lowers it when a drain retires
//! the version. A read-write commit reads every cell of its transaction at the moment its
//! commit timestamp is fixed, under the transaction's status lock, before anything is
//! proposed: a timestamp at or above any cell is refused as a restartable conflict, so nothing
//! acting under a retired version is ever written above the drain point.

use std::sync::{Mutex, PoisonError};

use rustegon_mvcc::Timestamp;

/// A commit deadline cell (module docs).
#[derive(Debug)]
pub struct CommitDeadline(Mutex<Timestamp>);

impl CommitDeadline {
    /// A cell at `at`.
    #[must_use]
    pub fn new(at: Timestamp) -> Self {
        Self(Mutex::new(at))
    }

    /// The current deadline.
    #[must_use]
    pub fn get(&self) -> Timestamp {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Moves the deadline up to `at` (never down).
    pub fn raise(&self, at: Timestamp) {
        let mut d = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *d = (*d).max(at);
    }

    /// Moves the deadline down to `at` (never up).
    pub fn lower(&self, at: Timestamp) {
        let mut d = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *d = (*d).min(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(wall: u64) -> Timestamp {
        Timestamp::new(wall, 0)
    }

    #[test]
    fn pd_747_deadline_only_rises_by_raise_and_only_falls_by_lower() {
        let d = CommitDeadline::new(ts(10));
        d.raise(ts(5));
        assert_eq!(d.get(), ts(10));
        d.raise(ts(20));
        assert_eq!(d.get(), ts(20));
        d.lower(ts(30));
        assert_eq!(d.get(), ts(20));
        d.lower(ts(15));
        assert_eq!(d.get(), ts(15));
    }
}
