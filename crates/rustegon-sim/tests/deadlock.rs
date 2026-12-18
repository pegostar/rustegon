// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The deadlock workload (TC-TXN-006, AC-TXN-007; `rustegon_sim::workload::deadlock`): a few
//! seeds per isolation level, with and without faults. The 200-seed runs are
//! `cargo run --release -p rustegon-sim -- --workload deadlock[-faults] --seeds 200`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustegon_sim::workload::{DeadlockConfig, ISOLATIONS, run_deadlock};

#[test]
fn tc_txn_006_deadlock_workload_cycles_across_ranges_and_coordinators() {
    for isolation in ISOLATIONS {
        for faults in [false, true] {
            for seed in 1..=3 {
                let stats = run_deadlock(&DeadlockConfig::new(seed, isolation, faults))
                    .unwrap_or_else(|f| panic!("{f}"));
                assert_eq!(stats.cycles + stats.chains, 8);
                assert_eq!(stats.detections.len() as u64, stats.cycles);
            }
        }
    }
}
