// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Range fragments in the transaction layer (PD-750, query-engine.md §6): a `Fragment` reads
//! and registers exactly as a `Scan`, keeps the rows the installed filter accepts and counts
//! `max_keys` in kept rows, on one range and across two; reducing stages answer one row with an
//! empty key per range part (increment 2). A test binary of its own: the filter is installed
//! once per process.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use common::{int, key, manual, manual_split, split_key};
use rustegon_mvcc::Timestamp;
use rustegon_txn::{
    TxnConfig, TxnCoordinator, TxnOptions,
    fragment::{
        DEFAULT_FRAGMENT_BUDGET, FragmentFilter, Keep, RowFilter, RowReducer,
        install_fragment_filter, parts_reduced, rows_dropped, set_fragment_budget,
    },
};

/// Keeps the values whose integer is even when the stages are `b"even"`; with `b"sum"` sums the
/// last bytes of the rows; reads no other stages.
struct Even;

impl FragmentFilter for Even {
    fn prepare(&self, stages: &[u8], _read_ts: Timestamp) -> Option<RowFilter> {
        (stages == b"even").then(|| -> RowFilter {
            Box::new(|v: &[u8]| match v.last() {
                Some(b) if b % 2 == 0 => Keep::Row,
                _ => Keep::Drop,
            })
        })
    }

    fn reducer(&self, stages: &[u8], _read_ts: Timestamp) -> Option<Box<dyn RowReducer>> {
        (stages == b"sum").then(|| -> Box<dyn RowReducer> { Box::new(Sum(0)) })
    }
}

struct Sum(u64);

impl RowReducer for Sum {
    fn add(&mut self, _key: &[u8], value: &[u8]) -> bool {
        self.0 += u64::from(value.last().copied().unwrap_or(0));
        true
    }

    fn finish(self: Box<Self>) -> Vec<u8> {
        self.0.to_le_bytes().to_vec()
    }
}

/// Serialises the tests: the budget and the counters are process-wide, and `cargo test` runs
/// every test of this binary in one process (nextest did not show it; gate-m14-lx-7b).
static SERIAL: Mutex<()> = Mutex::new(());

fn setup() -> MutexGuard<'static, ()> {
    let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    install_fragment_filter(Arc::new(Even));
    // A test that failed before restoring it must not leave a small budget behind.
    set_fragment_budget(DEFAULT_FRAGMENT_BUDGET);
    serial
}

fn fill(co: &TxnCoordinator, keys: &[Vec<u8>]) {
    let mut t = co.begin(TxnOptions::default());
    for (i, k) in keys.iter().enumerate() {
        t.put(k, Bytes::from(vec![0, u8::try_from(i).unwrap()]))
            .unwrap();
    }
    t.commit().unwrap();
}

fn last_bytes(rows: &[(Vec<u8>, Bytes)]) -> Vec<u8> {
    rows.iter().map(|(_, v)| *v.last().unwrap()).collect()
}

#[test]
fn pd_750_fragment_keeps_accepted_rows_and_counts_the_limit_in_kept_rows() {
    let _serial = setup();
    let (co, _clock) = manual(TxnConfig::default());
    let keys: Vec<Vec<u8>> = (1..=9).map(key).collect();
    fill(&co, &keys);
    let before = rows_dropped();
    let mut t = co.begin(TxnOptions::default());
    let (all, _) = t.scan_filtered(&key(0), &key(100), 100, b"even").unwrap();
    assert_eq!(last_bytes(&all), [0, 2, 4, 6, 8]);
    assert!(rows_dropped() >= before + 4);
    let (two, _) = t.scan_filtered(&key(0), &key(100), 2, b"even").unwrap();
    assert_eq!(last_bytes(&two), [0, 2], "the limit counts kept rows");
    // Stages the filter cannot read: every row, as a scan.
    let (unread, _) = t.scan_filtered(&key(0), &key(100), 100, b"other").unwrap();
    assert_eq!(unread.len(), 9);
    t.commit().unwrap();
}

/// The whole span is registered: a writer at a lower timestamp is pushed above the fragment's
/// read even on a key whose row the filter dropped.
#[test]
fn pd_750_fragment_registers_the_whole_span_like_a_scan() {
    let _serial = setup();
    let (co, _clock) = manual(TxnConfig::default());
    let keys: Vec<Vec<u8>> = (1..=4).map(key).collect();
    fill(&co, &keys);
    let mut writer = co.begin(TxnOptions::default());
    let mut reader = co.begin(TxnOptions::default());
    let rows = reader
        .scan_filtered(&key(0), &key(100), 100, b"even")
        .unwrap()
        .0;
    assert_eq!(last_bytes(&rows), [0, 2]);
    let read_ts = reader.read_ts();
    reader.commit().unwrap();
    // `key(2)` holds 1 (odd): dropped by the filter, still read.
    writer.put(&key(2), int(7)).unwrap();
    let commit_ts = writer.commit().unwrap().commit_ts;
    assert!(
        commit_ts > read_ts,
        "{commit_ts:?} not above the read {read_ts:?}"
    );
}

#[test]
fn pd_750_fragments_over_two_ranges_keep_and_order_rows() {
    let _serial = setup();
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    let mut keys: Vec<Vec<u8>> = (1..=4).map(key).collect();
    for n in 1..=4u8 {
        let mut k = split_key();
        k.push(n);
        keys.push(k);
    }
    fill(&co, &keys);
    let mut t = co.begin(TxnOptions::default());
    let (rows, _) = t.scan_filtered(&key(0), &[0xff], 100, b"even").unwrap();
    assert_eq!(last_bytes(&rows), [0, 2, 4, 6]);
    t.commit().unwrap();
}

/// Reducing stages: one row with an empty key per range part, holding the part's reduction;
/// the whole span is registered (a writer is pushed above the read).
#[test]
fn pd_750_reducing_fragments_answer_one_row_per_part_and_register_the_span() {
    let _serial = setup();
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    let mut keys: Vec<Vec<u8>> = (1..=4).map(key).collect();
    for n in 1..=4u8 {
        let mut k = split_key();
        k.push(n);
        keys.push(k);
    }
    fill(&co, &keys);
    let before = parts_reduced();
    let mut writer = co.begin(TxnOptions::default());
    let mut reader = co.begin(TxnOptions::default());
    let rows = reader
        .scan_filtered(&key(0), &[0xff], usize::MAX, b"sum")
        .unwrap()
        .0;
    let sums: Vec<(Vec<u8>, u64)> = rows
        .iter()
        .map(|(k, v)| (k.clone(), u64::from_le_bytes(v[..].try_into().unwrap())))
        .collect();
    assert_eq!(sums, [(vec![], 1 + 2 + 3), (vec![], 4 + 5 + 6 + 7)]);
    assert_eq!(parts_reduced() - before, 2);
    let read_ts = reader.read_ts();
    reader.commit().unwrap();
    writer.put(&keys[6], int(1)).unwrap();
    let commit_ts = writer.commit().unwrap().commit_ts;
    assert!(commit_ts > read_ts, "{commit_ts:?} not above {read_ts:?}");
}

/// Increment 4b (TC-QL-008): with a budget of 3 keys a fragment request stops early and says
/// where to resume; resuming there until no resume point is left gives the rows of one
/// unbudgeted read, and a reducing fragment answers one partial per request.
#[test]
fn pd_750_fragments_stop_at_their_budget_and_resume() {
    let _serial = setup();
    let (co, _clock, _a, _b) = manual_split(TxnConfig::default());
    let mut keys: Vec<Vec<u8>> = (1..=4).map(key).collect();
    for n in 1..=4u8 {
        let mut k = split_key();
        k.push(n);
        keys.push(k);
    }
    fill(&co, &keys);
    let mut t = co.begin(TxnOptions::default());
    let (whole, none) = t.scan_filtered(&key(0), &[0xff], 100, b"even").unwrap();
    assert!(none.is_none());
    set_fragment_budget(3);
    let (mut rows, mut from, mut calls) = (Vec::new(), key(0), 0);
    loop {
        calls += 1;
        let (page, resume) = t.scan_filtered(&from, &[0xff], 100, b"even").unwrap();
        rows.extend(page);
        match resume {
            Some(at) => from = at,
            None => break,
        }
    }
    assert_eq!(rows, whole);
    assert!(calls >= 3, "{calls} requests");
    let (mut sum, mut from, mut answers) = (0u64, key(0), 0);
    loop {
        let (page, resume) = t.scan_filtered(&from, &[0xff], usize::MAX, b"sum").unwrap();
        for (k, v) in page {
            assert_eq!(k, Vec::<u8>::new());
            sum += u64::from_le_bytes(v[..].try_into().unwrap());
            answers += 1;
        }
        match resume {
            Some(at) => from = at,
            None => break,
        }
    }
    set_fragment_budget(DEFAULT_FRAGMENT_BUDGET);
    assert_eq!(sum, (0..8).sum::<u64>());
    assert!(answers >= 3, "{answers} partials");
    t.commit().unwrap();
}
