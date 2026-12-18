// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Replica moves under the transactional workload of the multi-range simulator
//! (`MultiRangeConfig::rebalance`; distributed-architecture.md §5, replication.md §2 "Replica
//! changes"; FR-SHD-003, PD-670, PD-671): the split/merge workload on four nodes whose ranges
//! split off change replicas (add on a node without one, promote, remove), with and without
//! faults; Elle over the whole history, no lost or phantom write, every range converged on its
//! members.
//!
//! Scale: `RUSTEGON_SIM_SEEDS` seeds per sweep (default 10), starting at `RUSTEGON_SIM_SEED`
//! (default 1); the 200-seed runs are `rustegon-sim --workload rebalance[-faults]`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
fn fr_shd_003_rebalance_run_is_deterministic_per_seed() {
    let config = MultiRangeConfig::rebalance(0x2a, Isolation::Serializable, true);
    let first = run_multi_range(&config).unwrap();
    let second = run_multi_range(&config).unwrap();
    assert_eq!(first.digest, second.digest);
    assert_eq!(first.stats, second.stats);
    assert_eq!(first.history, second.history);
}

/// FR-SHD-003 (simulator): replicas move while transactions run, without and with faults
/// (message loss, partitions, leader transfers, power losses, a fault-point crash); every
/// check passes and moves happen.
#[test]
fn fr_shd_003_replica_moves_under_load_and_faults() {
    for faults in [false, true] {
        let stats = sweep(&MultiRangeConfig::rebalance(
            1,
            Isolation::Serializable,
            faults,
        ));
        assert!(stats.replica_changes > 0, "faults {faults}: {stats:?}");
        assert!(stats.committed > 0 && stats.splits > 0, "{stats:?}");
    }
}

/// TC-REP-016 in the multi-range harness (ADR-045, PD-740; FR-REP-004, FR-SHD-003): replica
/// moves with faults under epoch leases; half of the partitions stall the cut-off nodes, and a
/// stalled node that still holds a range another node serves refuses the probe read (a served
/// one fails the run). Every check passes and the probe runs.
#[test]
fn tc_rep_016_multi_range_stalled_deposed_holder_refuses_reads() {
    let mut config = MultiRangeConfig::rebalance(1, Isolation::Serializable, true);
    config.epoch_leases = true;
    let stats = sweep(&config);
    let c = &stats.cluster;
    assert!(c.stalls > 0 && c.epoch_increments > 0, "{stats:?}");
    assert!(c.deposed_probes > 0, "no probe: {stats:?}");
    assert!(stats.replica_changes > 0, "{stats:?}");
}

/// PD-743 regression (FR-REP-004, FR-SHD-003): seed 0x7a under epoch leases stalls node 3
/// while range 1006 removes node 4, which then applies its removal and its re-add in one batch.
/// Before the fix node 4 destroyed that replica, the leader promoted it as caught up and the
/// range never converged (negative control: `rebalance-faults --epoch-leases` 199/200 on the
/// parent, `target/lane-logs/em-rf-epoch-200-r3.log` of the lane worktree).
#[test]
fn pd_743_seed_0x7a_removal_and_re_add_in_one_batch_converges() {
    let mut config = MultiRangeConfig::rebalance(0x7a, Isolation::Serializable, true);
    config.epoch_leases = true;
    let report = run_multi_range(&config).unwrap_or_else(|f| panic!("{f}"));
    assert!(report.stats.cluster.stalls > 0, "{:?}", report.stats);
}
