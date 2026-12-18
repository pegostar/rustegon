// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-TXN-009, clock skew within the bound (transaction-management.md §1.1, §4.2;
//! consistency.md §6; PD-452, PD-510): three nodes with skewed clocks, a write acknowledged
//! while the next leaseholder is cut off, a transaction begun there afterwards and read once
//! the lease moved to it (`rustegon_sim::workload::clock_skew`). With the uncertainty interval
//! no read misses an acknowledged write; the negative control (the coordinators configured as
//! a single node, offset 0) reads stale. Beyond the bound the node stops itself instead
//! (`rustegon-cluster` `tests/lease.rs`, `tc_txn_009_node_beyond_the_bound_*`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustegon_sim::workload::{ClockSkewConfig, ClockSkewStats, ISOLATIONS, run_clock_skew};
use rustegon_txn::Isolation;

/// The worst case within the bound: the first holder 240 ms ahead, the reader 240 ms behind.
fn edge(isolation: Isolation, uncertainty: bool) -> ClockSkewConfig {
    ClockSkewConfig {
        offsets_ms: Some([240, -240, 0]),
        uncertainty,
        ..ClockSkewConfig::new(1, isolation)
    }
}

#[test]
fn tc_txn_009_skew_within_the_bound_never_reads_stale_across_a_lease_transfer() {
    for isolation in [Isolation::Serializable, Isolation::Snapshot] {
        let stats = run_clock_skew(&edge(isolation, true)).unwrap_or_else(|f| panic!("{f}"));
        assert!(stats.checked >= 8, "{isolation:?}: {stats:?}");
        assert_eq!(stats.stale, 0, "{isolation:?}: {stats:?}");
        // The scenario did put the read timestamp below the commit, and the interval caught it.
        assert!(stats.hazards > 0, "{isolation:?}: {stats:?}");
        assert!(
            stats.uncertainty_restarts >= stats.hazards,
            "{isolation:?}: {stats:?}"
        );
    }
}

/// Negative control: the same history with coordinators that have no uncertainty interval
/// misses acknowledged writes.
#[test]
fn tc_txn_009_negative_control_without_the_interval_reads_stale() {
    for isolation in [Isolation::Serializable, Isolation::Snapshot] {
        let stats = run_clock_skew(&edge(isolation, false)).unwrap();
        assert!(stats.hazards > 0, "{isolation:?}: {stats:?}");
        assert!(stats.stale > 0, "{isolation:?}: {stats:?}");
        assert_eq!(stats.uncertainty_restarts, 0, "{isolation:?}: {stats:?}");
    }
}

/// READ COMMITTED reads at a fresh timestamp taken on the new leaseholder, above every commit
/// it applied: no staleness and no restart needed.
#[test]
fn tc_txn_009_read_committed_needs_no_restart() {
    let stats = run_clock_skew(&edge(Isolation::ReadCommitted, true)).unwrap();
    assert_eq!(stats.stale, 0, "{stats:?}");
    assert!(stats.checked >= 8, "{stats:?}");
}

/// Seeded offsets within the bound, every isolation level: no stale read, deterministic.
#[test]
fn tc_txn_009_seeded_skews_within_the_bound() {
    let mut total = ClockSkewStats::default();
    for seed in 1..=8 {
        for isolation in ISOLATIONS {
            let config = ClockSkewConfig::new(seed, isolation);
            let stats = run_clock_skew(&config).unwrap_or_else(|f| panic!("{f}"));
            assert_eq!(stats, run_clock_skew(&config).unwrap(), "{config:?}");
            total.add(&stats);
        }
    }
    assert_eq!(total.stale, 0, "{total:?}");
    assert!(total.hazards > 0, "{total:?}");
}
