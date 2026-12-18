// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Committed changes of a key span in a timestamp window (FR-CDC-001/002; data-model.md §9,
//! PD-311): the version history that change data capture turns into change events.
//!
//! Every command a replica applies writes committed data as version keys
//! `K ‖ 0x00 ‖ inverted ts ‖ 0x0D` (key.rs); intents (meta entries) are provisional and are
//! never reported. So the committed changes of `[start, end)` with `after < ts <= upto` are
//! exactly the version keys of that span and window, and the history below each of them gives
//! the version it replaced (the pre-image). This reads the same on a single-node replica and
//! on any Raft replica that applied the commands, and after any crash: it is the applied state.
//!
//! **Window bound.** The caller must only ask for `upto` at a *closed* timestamp (no commit at
//! or below it can still happen, `TxnCoordinator::resolved_timestamp`): then the window never
//! changes once read, which is what makes a resolved timestamp a promise.
//!
//! **GC.** The engine view is pinned before the GC threshold is checked against `after` (as
//! every read, read.rs): a window starting at or above the threshold sees every version in it
//! and, for each, the version it replaced (GC keeps the newest base at or below the threshold).
//! Below the threshold the history is gone: [`MvccError::BelowGcThreshold`], which change data
//! capture reports as an expired resume token (`RGN-1032`).

use crate::{
    error::{MvccError, Result},
    hlc::Timestamp,
    key::{MvccKey, meta_key},
    read::{MvccReader, span_iterator},
    value::VersionValue,
};

/// One committed version in a change window ([`MvccReader::scan_changes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChange {
    /// The logical key.
    pub key: Vec<u8>,
    /// The version's (commit) timestamp.
    pub ts: Timestamp,
    /// The version: a value or a tombstone (merge operands are not changes of a document key
    /// and are skipped).
    pub value: VersionValue,
    /// The newest base version (value or tombstone) older than `ts`, if any: what a read just
    /// below `ts` sees (`None` or a tombstone = absent).
    pub previous: Option<VersionValue>,
}

impl MvccReader<'_> {
    /// Calls `visit` for every committed version of the logical keys in `[start, end)` whose
    /// timestamp is in `(after, upto]` and whose key passes `wanted`, key by key in ascending
    /// key order and, per key, in ascending timestamp order (module docs). Returns early with
    /// the first error of `visit`.
    ///
    /// # Errors
    /// [`MvccError::BelowGcThreshold`] (`RGN-2007`) when `after` is below the GC threshold;
    /// corruption and storage errors; the errors of `visit`.
    pub fn scan_changes(
        &self,
        start: &[u8],
        end: &[u8],
        after: Timestamp,
        upto: Timestamp,
        wanted: &dyn Fn(&[u8]) -> bool,
        visit: &mut dyn FnMut(KeyChange) -> Result<()>,
    ) -> Result<()> {
        let mut iter = span_iterator(self.engine, start, end)?;
        self.check_gc(after)?;
        if after >= upto {
            return Ok(());
        }
        iter.seek(start)?;
        // Versions of the current key in the window, newest first, and the base below them.
        let mut window: Vec<(Timestamp, VersionValue)> = Vec::new();
        while iter.valid() {
            let key = MvccKey::decode(iter.key())?.logical().to_vec();
            if key.as_slice() >= end {
                break;
            }
            let meta = meta_key(&key);
            let take = wanted(&key);
            window.clear();
            let mut previous = None;
            while iter.valid() && iter.key().starts_with(&meta) {
                // Intents (the meta entry) are provisional: never a change.
                if let MvccKey::Version(_, ts) = MvccKey::decode(iter.key())?
                    && take
                {
                    if ts <= after {
                        let value = VersionValue::decode(&iter.value())?;
                        if value.is_base() {
                            previous = Some(value);
                            break;
                        }
                    } else if ts <= upto {
                        window.push((ts, VersionValue::decode(&iter.value())?));
                    }
                }
                iter.next()?;
            }
            // Past the rest of this key's history (older versions are not needed).
            while iter.valid() && iter.key().starts_with(&meta) {
                iter.next()?;
            }
            for (ts, value) in window.drain(..).rev() {
                if !value.is_base() {
                    continue;
                }
                visit(KeyChange {
                    key: key.clone(),
                    ts,
                    value: value.clone(),
                    previous: previous.replace(value),
                })?;
            }
        }
        Ok(())
    }
}

impl MvccReader<'_> {
    /// The logical keys of `[start, end)` whose newest version at or below `upto` is newer than
    /// `after` (any version: value, tombstone or merge operand), each with its committed value
    /// at `upto` (`None`: absent, a delete), ascending; at most `max_keys` of them, then the key
    /// to resume from (PD-757, `RangeRequest::ExportChanges`: an incremental cluster backup).
    ///
    /// A merge operand counts as a change, unlike in [`MvccReader::scan_changes`]: a counter
    /// incremented since `after` must reach the backup with its folded value at `upto`. As for
    /// [`MvccReader::scan_committed`], only correct at a closed `upto`; the GC threshold and
    /// floor are checked against `after`, because a tombstone collected since `after` would
    /// leave a deleted key out of the export and the restore would bring it back.
    ///
    /// # Errors
    /// [`MvccError::BelowGcThreshold`] (`RGN-2007`) when `after` is below the GC threshold or
    /// floor; corruption and storage errors.
    pub fn scan_changed_keys(
        &self,
        start: &[u8],
        end: &[u8],
        after: Timestamp,
        upto: Timestamp,
        max_keys: usize,
    ) -> Result<ChangedKeys> {
        let mut iter = span_iterator(self.engine, start, end)?;
        self.check_gc(after)?;
        if after >= upto {
            return Ok((Vec::new(), None));
        }
        let mut changed: Vec<Vec<u8>> = Vec::new();
        let mut resume = None;
        iter.seek(start)?;
        while iter.valid() {
            let key = MvccKey::decode(iter.key())?.logical().to_vec();
            if key.as_slice() >= end {
                break;
            }
            if changed.len() >= max_keys.max(1) {
                resume = Some(key);
                break;
            }
            let meta = meta_key(&key);
            // Versions come newest first: the first one at or below `upto` decides.
            let mut newest = None;
            while iter.valid() && iter.key().starts_with(&meta) {
                if let MvccKey::Version(_, ts) = MvccKey::decode(iter.key())?
                    && ts <= upto
                    && newest.is_none()
                {
                    newest = Some(ts);
                }
                iter.next()?;
            }
            if newest.is_some_and(|ts| ts > after) {
                changed.push(key);
            }
        }
        let mut out = Vec::with_capacity(changed.len());
        for key in changed {
            let value = self.get_committed(&key, upto)?;
            out.push((key, value));
        }
        Ok((out, resume))
    }
}

/// What [`MvccReader::scan_changed_keys`] returns: `(key, value at upto)` pairs and the key to
/// resume from when the budget ran out.
pub type ChangedKeys = (Vec<(Vec<u8>, Option<bytes::Bytes>)>, Option<Vec<u8>>);

/// The timestamp just below `ts` (`ts` itself for [`Timestamp::MIN`]): the exclusive lower
/// bound of a window that must include `ts`.
#[must_use]
pub fn just_below(ts: Timestamp) -> Timestamp {
    match (ts.wall, ts.logical) {
        (0, 0) => ts,
        (wall, 0) => Timestamp::new(wall - 1, u32::MAX),
        (wall, logical) => Timestamp::new(wall, logical - 1),
    }
}

/// Maps the GC error of [`MvccReader::scan_changes`] for callers that only expect that one.
#[must_use]
pub fn is_below_gc(err: &MvccError) -> bool {
    matches!(err, MvccError::BelowGcThreshold { .. })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::type_complexity,
        clippy::assert_is_empty
    )]

    use std::{path::Path, sync::Arc};

    use bytes::Bytes;
    use rustegon_sim::SimFileSystem;
    use rustegon_storage::{EngineOptions, LsmEngine};

    use super::*;
    use crate::{
        gc::{GcThreshold, mvcc_engine_options},
        value::TxnMeta,
        write::MvccWriter,
    };

    fn engine(gc: &Arc<GcThreshold>) -> LsmEngine {
        let options = mvcc_engine_options(EngineOptions::default(), Arc::clone(gc));
        LsmEngine::open(Arc::new(SimFileSystem::new()), Path::new("/store"), options).unwrap()
    }

    fn ts(w: u64) -> Timestamp {
        Timestamp::new(w, 0)
    }

    fn val(s: &str) -> VersionValue {
        VersionValue::Value(Bytes::copy_from_slice(s.as_bytes()))
    }

    fn changes(
        engine: &LsmEngine,
        gc: &GcThreshold,
        after: u64,
        upto: u64,
    ) -> Result<Vec<(Vec<u8>, u64, VersionValue, Option<VersionValue>)>> {
        let mut out = Vec::new();
        MvccReader::new(engine, Some(gc)).scan_changes(
            b"a",
            b"z",
            ts(after),
            ts(upto),
            &|k| k != b"skip",
            &mut |c| {
                out.push((c.key, c.ts.wall, c.value, c.previous));
                Ok(())
            },
        )?;
        Ok(out)
    }

    #[test]
    fn fr_cdc_002_window_versions_come_with_the_version_they_replaced() {
        let gc = Arc::new(GcThreshold::default());
        let engine = engine(&gc);
        let mut w = MvccWriter::new(&engine, None);
        w.put_version(b"k1", ts(1), &val("a")).unwrap();
        w.put_version(b"k1", ts(3), &val("b")).unwrap();
        w.put_version(b"k1", ts(5), &VersionValue::Tombstone)
            .unwrap();
        w.put_version(b"k2", ts(4), &val("x")).unwrap();
        w.put_version(b"skip", ts(4), &val("x")).unwrap();
        w.put_version(b"zz", ts(4), &val("outside")).unwrap();
        w.commit().unwrap();
        // An intent is never a change.
        let mut w = MvccWriter::new(&engine, None);
        let meta = TxnMeta {
            txn_id: [7; 16],
            epoch: 0,
            write_ts: ts(4),
            seq: 1,
            anchor_key: b"k3".to_vec(),
            ignored_seq_ranges: Vec::new(),
        };
        w.put_intent(b"k3", &meta, val("provisional")).unwrap();
        w.commit().unwrap();

        let got = changes(&engine, &gc, 2, 5).unwrap();
        assert_eq!(
            got,
            vec![
                (b"k1".to_vec(), 3, val("b"), Some(val("a"))),
                (b"k1".to_vec(), 5, VersionValue::Tombstone, Some(val("b"))),
                (b"k2".to_vec(), 4, val("x"), None),
            ]
        );
        // The window is half open: `after` excluded, `upto` included.
        assert_eq!(changes(&engine, &gc, 3, 4).unwrap().len(), 1);
        assert!(changes(&engine, &gc, 5, 9).unwrap().is_empty());
    }

    #[test]
    fn fr_cdc_003_window_below_the_gc_threshold_is_refused() {
        let gc = Arc::new(GcThreshold::default());
        let engine = engine(&gc);
        gc.advance(ts(10));
        let err = changes(&engine, &gc, 9, 20).unwrap_err();
        assert!(is_below_gc(&err), "{err:?}");
        assert!(changes(&engine, &gc, 10, 20).unwrap().is_empty());
    }

    fn changed(
        engine: &LsmEngine,
        gc: &GcThreshold,
        after: u64,
        upto: u64,
        max: usize,
    ) -> Result<(Vec<(Vec<u8>, Option<Bytes>)>, Option<Vec<u8>>)> {
        MvccReader::new(engine, Some(gc)).scan_changed_keys(b"a", b"z", ts(after), ts(upto), max)
    }

    fn counter(delta: i64) -> VersionValue {
        VersionValue::MergeOperand(Bytes::from(
            rustegon_storage::merge::MergeOperand::CounterDelta(delta).encode(),
        ))
    }

    #[test]
    fn pd_757_changed_keys_count_merges_and_deletes_with_their_value_at_upto() {
        let gc = Arc::new(GcThreshold::default());
        let engine = engine(&gc);
        let mut w = MvccWriter::new(&engine, None);
        w.put_version(b"same", ts(1), &val("old")).unwrap();
        w.put_version(b"upd", ts(1), &val("a")).unwrap();
        w.put_version(b"upd", ts(3), &val("b")).unwrap();
        w.put_version(b"upd", ts(9), &val("after upto")).unwrap();
        w.put_version(b"del", ts(1), &val("x")).unwrap();
        w.put_version(b"del", ts(4), &VersionValue::Tombstone)
            .unwrap();
        w.put_version(b"ctr", ts(1), &counter(5)).unwrap();
        w.put_version(b"ctr", ts(4), &counter(2)).unwrap();
        w.put_version(b"late", ts(9), &val("only after upto"))
            .unwrap();
        w.commit().unwrap();
        // An intent is never a change.
        let mut w = MvccWriter::new(&engine, None);
        let meta = TxnMeta {
            txn_id: [7; 16],
            epoch: 0,
            write_ts: ts(4),
            seq: 1,
            anchor_key: b"same".to_vec(),
            ignored_seq_ranges: Vec::new(),
        };
        w.put_intent(b"same", &meta, val("provisional")).unwrap();
        w.commit().unwrap();

        let (rows, resume) = changed(&engine, &gc, 2, 5, 100).unwrap();
        let folded = rustegon_storage::merge::full_merge(
            None,
            [counter(5), counter(2)].iter().map(|v| match v {
                VersionValue::MergeOperand(op) => op.as_ref(),
                _ => unreachable!(),
            }),
        )
        .unwrap();
        assert_eq!(
            rows,
            vec![
                (b"ctr".to_vec(), Some(Bytes::from(folded))),
                (b"del".to_vec(), None),
                (b"upd".to_vec(), Some(Bytes::from_static(b"b"))),
            ]
        );
        assert_eq!(resume, None);
        // The budget: two keys, then resume at the third changed-or-not key.
        let (rows, resume) = changed(&engine, &gc, 2, 5, 2).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(resume.as_deref(), Some(&b"late"[..]));
        // The window is half open: `after` excluded, `upto` included.
        assert_eq!(changed(&engine, &gc, 3, 4, 100).unwrap().0.len(), 2);
        assert!(changed(&engine, &gc, 5, 8, 100).unwrap().0.is_empty());
    }

    #[test]
    fn pd_757_changed_keys_below_the_gc_threshold_are_refused() {
        let gc = Arc::new(GcThreshold::default());
        let engine = engine(&gc);
        gc.advance(ts(10));
        let err = changed(&engine, &gc, 9, 20, 10).unwrap_err();
        assert!(is_below_gc(&err), "{err:?}");
        assert!(changed(&engine, &gc, 10, 20, 10).unwrap().0.is_empty());
    }

    #[test]
    fn just_below_orders_strictly_below() {
        for t in [ts(5), Timestamp::new(5, 3), Timestamp::new(1, 0)] {
            assert!(just_below(t) < t);
        }
        assert_eq!(just_below(Timestamp::MIN), Timestamp::MIN);
    }
}
