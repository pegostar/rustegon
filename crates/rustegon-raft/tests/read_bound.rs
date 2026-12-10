// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! How much of the log a leader reads for one append (FR-REP-001, AC-REP-001): raft-rs asks for
//! a follower's whole missing tail and keeps one entry (`max_size_per_msg` 0), so the read must
//! stop where the size bound stops, or a learner joining a long log is sent one entry per full
//! read of the tail and never catches up (M5 chaos run 2026-12-04).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use common::open;
use rustegon_raft::LogBatch;
use rustegon_sim::SimFileSystem;

const GROUP: u64 = 1;

#[test]
fn fr_rep_001_prefix_end_stops_at_the_size_bound() {
    let fs = Arc::new(SimFileSystem::new());
    let mut store = open(&fs, 1 << 20).unwrap();
    for i in 1..=100 {
        let mut b = LogBatch::new();
        b.append(GROUP, i, 1, vec![0u8; 10]);
        store.write(&b).unwrap();
    }
    // A bound of 0 still lets one entry through (raft-rs `limit_size`).
    assert_eq!(store.prefix_end(GROUP, 1, 101, 0), 2);
    // Ten bytes each: 25 bytes admit two entries, the third would exceed.
    assert_eq!(store.prefix_end(GROUP, 40, 101, 25), 42);
    assert_eq!(store.prefix_end(GROUP, 1, 101, u64::MAX), 101);
    // An empty range and an unknown group are left to `entries` to answer.
    assert_eq!(store.prefix_end(GROUP, 5, 5, 0), 5);
    assert_eq!(store.prefix_end(9, 1, 3, 0), 3);
}
