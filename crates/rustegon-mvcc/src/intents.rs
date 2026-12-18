// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The intents of a key span as the per-range closed timestamps of `rustegon-txn` follow them
//! (replication.md §5, PD-578 (a), PD-581): what a proposed batch does to them
//! ([`intents_of`]) and where they are in an engine ([`scan_intents`]).

use rustegon_storage::{BatchOp, LsmEngine, WriteBatch};

use crate::{
    error::Result,
    hlc::Timestamp,
    key::{LOCAL_PREFIX, MvccKey},
    value::IntentValue,
};

/// What a batch does to the intents of its range: logical key → `Some(write ts)` for an
/// intent written, `None` for a meta slot deleted or overwritten by a non-intent value.
pub type IntentDelta = Vec<(Vec<u8>, Option<Timestamp>)>;

/// The intent changes of `batch` (type docs); `None` when the batch does something the index
/// cannot follow (a range deletion, a merge operand on a meta slot): rebuild then.
///
/// Intents live at the meta slot `K ‖ 0x00` of non-local keys (transaction records are
/// range-local, `0x01 …`). A meta slot of a non-local key that does not hold an intent (a
/// meta1 entry, `0x02 'm' …`, written by split and merge triggers) is not one.
#[must_use]
pub fn intents_of(batch: &WriteBatch) -> Option<IntentDelta> {
    let mut delta = Vec::new();
    for op in batch.ops() {
        match op {
            BatchOp::Put(key, value) => {
                if let Some(logical) = intent_slot(key) {
                    let ts = IntentValue::decode_meta(value).ok().map(|m| m.write_ts);
                    delta.push((logical.to_vec(), ts));
                }
            }
            BatchOp::Delete(key) | BatchOp::SingleDelete(key) => {
                if let Some(logical) = intent_slot(key) {
                    delta.push((logical.to_vec(), None));
                }
            }
            BatchOp::Merge(key, _) => {
                if intent_slot(key).is_some() {
                    return None;
                }
            }
            BatchOp::DeleteRange(..) => return None,
        }
    }
    Some(delta)
}

/// The logical key whose meta slot `key` is, for a non-local key.
fn intent_slot(key: &[u8]) -> Option<&[u8]> {
    match MvccKey::decode(key) {
        Ok(MvccKey::Meta(logical)) if logical.first().is_some_and(|b| *b > LOCAL_PREFIX) => {
            Some(logical)
        }
        _ => None,
    }
}

/// The intents of `[start, end)` (`end` empty: the end of the keyspace) in `engine`.
///
/// One seek per logical key: every engine key of a logical key `K` starts with `K ‖ 0x00`, and
/// every later logical key is at or after `K ‖ 0x01` (no logical key continues another with
/// `0x00`; `rustegon_mvcc::key` ordering argument), so the versions of `K` are skipped.
///
/// # Errors
/// Corruption (a key without an MVCC suffix) and storage errors.
pub fn scan_intents(
    engine: &LsmEngine,
    start: &[u8],
    end: &[u8],
) -> Result<Vec<(Vec<u8>, Timestamp)>> {
    let mut out = Vec::new();
    // Range-local keys (`0x01 …`) hold transaction records, not intents.
    let first = [LOCAL_PREFIX + 1];
    let from = if start < first.as_slice() {
        &first[..]
    } else {
        start
    };
    let mut iter = engine.iterator(None)?;
    iter.seek(from)?;
    while iter.valid() {
        let key = iter.key();
        if !end.is_empty() && key >= end {
            break;
        }
        let logical = match MvccKey::decode(key)? {
            MvccKey::Meta(logical) => {
                if let Ok(meta) = IntentValue::decode_meta(&iter.value()) {
                    out.push((logical.to_vec(), meta.write_ts));
                }
                logical.to_vec()
            }
            MvccKey::Version(logical, _) => logical.to_vec(),
        };
        let mut next = logical;
        next.push(0x01);
        iter.seek(&next)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::{path::Path, sync::Arc};

    use rustegon_sim::SimFileSystem;
    use rustegon_storage::EngineOptions;

    use super::*;
    use crate::{
        key::{meta_key, version_key},
        value::{TxnMeta, VersionValue},
    };

    fn intent(ts: Timestamp) -> Vec<u8> {
        IntentValue {
            meta: TxnMeta {
                txn_id: [7; 16],
                epoch: 0,
                write_ts: ts,
                seq: 1,
                anchor_key: b"a".to_vec(),
                ignored_seq_ranges: Vec::new(),
            },
            value: VersionValue::Value(bytes::Bytes::from_static(b"v")),
            history: Vec::new(),
        }
        .encode()
    }

    #[test]
    fn tc_rep_006_batches_tell_their_intents() {
        let t = Timestamp::new(5, 0);
        let mut batch = WriteBatch::new();
        batch.put(&meta_key(b"\x03a"), intent(t));
        batch.delete(&meta_key(b"\x03b"));
        batch.single_delete(&meta_key(b"\x03c"));
        batch.put(&version_key(b"\x03d", t), vec![1]);
        // Transaction records are range-local; meta1 entries are no intents.
        batch.put(&meta_key(b"\x01kanchor"), vec![1, 2, 3]);
        batch.put(&meta_key(b"\x02mend"), vec![1, 2, 3]);
        assert_eq!(
            intents_of(&batch).unwrap(),
            vec![
                (b"\x03a".to_vec(), Some(t)),
                (b"\x03b".to_vec(), None),
                (b"\x03c".to_vec(), None),
                (b"\x02mend".to_vec(), None),
            ]
        );
        let mut ranged = WriteBatch::new();
        ranged.delete_range(b"\x03a", b"\x03z");
        assert!(
            intents_of(&ranged).is_none(),
            "a range deletion is not followed"
        );
    }

    #[test]
    fn tc_rep_006_scan_finds_the_intents_of_a_span_only() {
        let fs = Arc::new(SimFileSystem::new());
        let engine = LsmEngine::open(fs, Path::new("/lsm"), EngineOptions::default()).unwrap();
        let (t1, t2) = (Timestamp::new(5, 0), Timestamp::new(7, 0));
        let mut batch = WriteBatch::new();
        for k in [&b"a"[..], b"b", b"c"] {
            for wall in 1..4 {
                batch.put(&version_key(k, Timestamp::new(wall, 0)), vec![1]);
            }
        }
        batch.put(&meta_key(b"a"), intent(t1));
        batch.put(&meta_key(b"c"), intent(t2));
        // A key continuing another one, a meta1 entry and a transaction record.
        batch.put(&meta_key(b"a"), intent(t2));
        batch.put(&meta_key(b"mend"), vec![9, 9]);
        batch.put(&meta_key(b"kanchor"), intent(t1));
        engine.write(&batch).unwrap();
        assert_eq!(
            scan_intents(&engine, b"", b"").unwrap(),
            vec![
                (b"a".to_vec(), t1),
                (b"a".to_vec(), t2),
                (b"c".to_vec(), t2),
            ]
        );
        assert_eq!(
            scan_intents(&engine, b"b", b"d").unwrap(),
            vec![(b"c".to_vec(), t2)]
        );
        assert_eq!(
            scan_intents(&engine, b"", b"a").unwrap(),
            vec![(b"a".to_vec(), t1)]
        );
    }
}
