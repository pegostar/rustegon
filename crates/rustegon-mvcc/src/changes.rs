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
        if let Some(gc) = self.gc {
            gc.check(after)?;
        }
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

    #[test]
    fn just_below_orders_strictly_below() {
        for t in [ts(5), Timestamp::new(5, 3), Timestamp::new(1, 0)] {
            assert!(just_below(t) < t);
        }
        assert_eq!(just_below(Timestamp::MIN), Timestamp::MIN);
    }
}
