// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Splits and merges under the transactional workload of the multi-range simulator
//! (`MultiRangeConfig::split_merge`; distributed-architecture.md §11 TC-SHD-001…004, AC-SHD-002,
//! FR-SHD-001; PD-547): Elle over the whole history, no lost or phantom write, convergence of
//! layout, positions and data on every node.
//!
//! Scale: `RUSTEGON_SIM_SEEDS` seeds per sweep (default 10), starting at `RUSTEGON_SIM_SEED`
//! (default 1); the 200-seed runs are `rustegon-sim --workload split-merge[-faults]`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustegon_cluster::SPLIT_FAULT_POINTS;
use rustegon_sim::workload::{MultiRangeConfig, MultiRangeStats, run_multi_range};
use rustegon_txn::Isolation;

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| {
            v.strip_prefix("0x")
                .map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        })
        .unwrap_or(default)
}

fn sweep(base: &MultiRangeConfig) -> MultiRangeStats {
    let start = env("RUSTEGON_SIM_SEED", 1);
    let mut total = MultiRangeStats::default();
    for seed in start..start + env("RUSTEGON_SIM_SEEDS", 10) {
        let config = MultiRangeConfig {
            seed,
            ..base.clone()
        };
        let report = run_multi_range(&config).unwrap_or_else(|f| panic!("{f}"));
        total.add(&report.stats);
    }
    total
}

#[test]
fn fr_shd_001_split_merge_run_is_deterministic_per_seed() {
    let config = MultiRangeConfig::split_merge(0x2a, Isolation::Serializable, true);
    let first = run_multi_range(&config).unwrap();
    let second = run_multi_range(&config).unwrap();
    assert_eq!(first.digest, second.digest);
    assert_eq!(first.stats, second.stats);
    assert_eq!(first.history, second.history);
}

/// TC-SHD-001 and TC-SHD-002 (simulator): splits and merges while transactions run, some in
/// the middle of a transaction, at every isolation level; every check passes.
#[test]
fn tc_shd_001_002_splits_and_merges_under_load() {
    for isolation in [
        Isolation::Serializable,
        Isolation::Snapshot,
        Isolation::ReadCommitted,
    ] {
        let stats = sweep(&MultiRangeConfig::split_merge(1, isolation, false));
        assert!(
            stats.splits > 0 && stats.merges > 0,
            "{isolation:?}: {stats:?}"
        );
        assert!(
            stats.committed > 0 && stats.cross_range_committed > 0,
            "{stats:?}"
        );
        assert_eq!(stats.info, 0, "{isolation:?}: {stats:?}");
    }
}

/// TC-SHD-003 (simulator): a crash at each fault point of splits and merges (and the
/// cluster's and transaction layer's, seeded) is survived: the node restarts into the layout
/// its engine and logs give, the checks pass.
#[test]
fn tc_shd_003_crash_at_every_split_and_merge_fault_point() {
    for (i, point) in SPLIT_FAULT_POINTS.iter().enumerate() {
        let mut hit = false;
        // The k-th hit of the point; a few hit counts so that a split and a merge both crash.
        for k in 1..=4 {
            let mut config = MultiRangeConfig::split_merge(
                11 + i as u64 * 7 + k,
                Isolation::Serializable,
                false,
            );
            config.crash_point = Some(((*point).to_owned(), k));
            let report = run_multi_range(&config).unwrap_or_else(|f| panic!("{point}: {f}"));
            if report.stats.cluster.fault_crashes == 1 {
                assert!(report.stats.cluster.restarts >= 1, "{point}");
                hit = true;
            }
        }
        assert!(hit, "{point} never crashed a node");
    }
    // Seeded among every point, with faults.
    let stats = sweep(&MultiRangeConfig::split_merge(
        1,
        Isolation::Serializable,
        true,
    ));
    assert!(stats.cluster.fault_crashes > 0, "{stats:?}");
}

/// TC-SHD-004 (simulator): splits and merges racing leader transfers, lease moves (every merge
/// moves a lease first), partitions, message loss and node restarts.
#[test]
fn tc_shd_004_splits_and_merges_race_leader_and_lease_moves() {
    let stats = sweep(&MultiRangeConfig::split_merge(
        1,
        Isolation::Serializable,
        true,
    ));
    assert!(stats.splits > 0 && stats.merges > 0, "{stats:?}");
    assert!(
        stats.cluster.transfers > 0 && stats.cluster.partitions > 0,
        "{stats:?}"
    );
    assert!(stats.cluster.restarts > 0, "{stats:?}");
}
