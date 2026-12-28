// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The multi-range simulator (PD-446 (a), PD-490; prepares AC-TXN-002, TC-TXN-004): the
//! cluster harness is deterministic per seed, every fault point of `rustegon-cluster` is
//! reachable and a crash at it is survived, the list-append workload passes on every range
//! with and without faults, and its checks catch a lost and a phantom write.
//!
//! Scale: `RUSTEGON_SIM_SEEDS` seeds per sweep (default 10), starting at `RUSTEGON_SIM_SEED`
//! (default 1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustegon_cluster::FAULT_POINTS;
use rustegon_sim::{
    checker::{Op, Outcome},
    workload::{MultiRangeConfig, MultiRangeStats, check_history, run_multi_range},
};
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
fn tc_txn_004_harness_is_deterministic_per_seed() {
    let mut config = MultiRangeConfig::new(0x2a, Isolation::Serializable, true);
    config.cross_range = true;
    let first = run_multi_range(&config).unwrap();
    let second = run_multi_range(&config).unwrap();
    assert_eq!(first.digest, second.digest);
    assert_eq!(first.stats, second.stats);
    assert_eq!(first.history, second.history);
    assert_eq!(first.fault_hits, second.fault_hits);
    // The digest covers the run: another seed gives another trace.
    config.seed = 0x2b;
    assert_ne!(run_multi_range(&config).unwrap().digest, first.digest);
}

#[test]
fn tc_txn_004_every_cluster_fault_point_is_hit_and_survived() {
    for (i, point) in FAULT_POINTS.iter().enumerate() {
        let mut config = MultiRangeConfig::new(7 + i as u64, Isolation::Serializable, false);
        config.crash_point = Some(((*point).to_owned(), 5));
        let report = run_multi_range(&config).unwrap_or_else(|f| panic!("{point}: {f}"));
        assert_eq!(report.stats.cluster.fault_crashes, 1, "{point}");
        assert_eq!(report.stats.cluster.restarts, 1, "{point}");
        for name in FAULT_POINTS {
            assert!(
                report.fault_hits.get(name).is_some_and(|n| *n > 0),
                "{name} never hit: {:?}",
                report.fault_hits
            );
        }
    }
}

#[test]
fn tc_txn_004_multi_range_without_faults() {
    let stats = sweep(&MultiRangeConfig::new(1, Isolation::Serializable, false));
    assert!(stats.committed > 0);
    assert_eq!(stats.info, 0, "{stats:?}");
    assert_eq!(stats.cluster.lost, 0, "{stats:?}");
}

#[test]
fn tc_txn_004_multi_range_with_faults_and_parallel_commits() {
    let mut config = MultiRangeConfig::new(1, Isolation::Serializable, true);
    config.cross_range = true;
    let stats = sweep(&config);
    assert!(stats.committed > 0, "{stats:?}");
    assert!(stats.cross_range_committed > 0, "{stats:?}");
    let c = &stats.cluster;
    assert!(
        c.partitions > 0 && c.transfers > 0 && c.restarts > 0,
        "{stats:?}"
    );
    assert!(
        c.lost > 0 && c.delayed > 0 && c.fault_crashes > 0,
        "{stats:?}"
    );
    assert!(stats.leader_changes > 0, "{stats:?}");
}

/// NFR-REL-003, ADR-052: bits flip in the SSTs of one node while transactions run under network
/// faults, restarts and a fault-point crash. No acknowledged write is lost, no read returns
/// anything but the truth or an error, and the damaged replicas end equal to the others.
#[test]
fn nfr_rel_003_bit_flips_under_faults_lose_nothing() {
    let mut config = MultiRangeConfig::new(1, Isolation::Serializable, true);
    config.cross_range = true;
    config.bit_flips = true;
    let stats = sweep(&config);
    assert!(stats.committed > 0, "{stats:?}");
    assert!(stats.cluster.damaged_blocks > 0, "{stats:?}");
    assert!(stats.cluster.rebuilt > 0, "{stats:?}");
    // 0x2: a node did not reopen, as the open read past its own keys into a corrupt block;
    // 0x9d: a corrupt block under a corrupt index partition had no key span.
    for seed in [0x2, 0x9d] {
        config.seed = seed;
        run_multi_range(&config).unwrap_or_else(|f| panic!("{f}"));
    }
}

/// As above while ranges split, merge and move between four nodes: a damaged block may hold
/// keys of ranges this node no longer has, which no snapshot brings back.
#[test]
fn nfr_rel_003_bit_flips_while_ranges_move_lose_nothing() {
    let mut config = MultiRangeConfig::rebalance(1, Isolation::Serializable, true);
    config.bit_flips = true;
    let stats = sweep(&config);
    assert!(stats.replica_changes > 0, "{stats:?}");
    assert!(stats.cluster.damaged_blocks > 0, "{stats:?}");
}

#[test]
fn tc_txn_004_multi_range_five_nodes_eight_ranges() {
    let mut config = MultiRangeConfig::new(1, Isolation::Snapshot, true);
    config.nodes = 5;
    config.ranges = 8;
    config.txns = 160;
    let start = env("RUSTEGON_SIM_SEED", 1);
    for seed in start..start + env("RUSTEGON_SIM_SEEDS", 10).min(4) {
        config.seed = seed;
        run_multi_range(&config).unwrap_or_else(|f| panic!("{f}"));
    }
}

#[test]
fn tc_txn_004_checks_catch_lost_and_phantom_writes() {
    let config = MultiRangeConfig::new(3, Isolation::Serializable, false);
    let history = run_multi_range(&config).unwrap().history.txns;
    check_history(&config, &history).unwrap();
    // The final reads are the last transactions: one read list per key of each range.
    let (index, key, list) = history
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, t)| {
            t.ops.iter().find_map(|op| match op {
                Op::ReadList {
                    key,
                    value: Some(list),
                } if !list.is_empty() => Some((i, *key, list.clone())),
                _ => None,
            })
        })
        .unwrap();
    let with_final = |list: Vec<u64>| {
        let mut h = history.clone();
        for op in &mut h[index].ops {
            if let Op::ReadList { key: k, value } = op
                && *k == key
            {
                *value = Some(list.clone());
            }
        }
        h
    };
    // An acknowledged append missing from the final list.
    let dropped = with_final(list[..list.len() - 1].to_vec());
    let err = check_history(&config, &dropped).unwrap_err();
    assert!(err.contains("lost") || err.contains("violated"), "{err}");
    // An element nobody appended.
    let mut phantom = list.clone();
    phantom.push(u64::MAX);
    let err = check_history(&config, &with_final(phantom)).unwrap_err();
    assert!(
        err.contains("never appended") || err.contains("violated"),
        "{err}"
    );
    // A failed append that became visible.
    let mut failed = history.clone();
    let writer = failed
        .iter_mut()
        .find(|t| {
            t.outcome == Outcome::Ok
                && t.ops
                    .iter()
                    .any(|op| matches!(op, Op::Append { key: k, value } if *k == key && *value == list[0]))
        })
        .unwrap();
    writer.outcome = Outcome::Fail;
    let err = check_history(&config, &failed).unwrap_err();
    assert!(err.contains("visible") || err.contains("violated"), "{err}");
}

/// TC-TXN-004 in the cluster simulation: a crash of the gateway at each fault point of the
/// transaction layer that the cross-range workload reaches (every commit-protocol step;
/// recovery runs after a crash past STAGING) is survived: Elle, no lost or phantom write,
/// convergence.
#[test]
fn tc_txn_004_every_txn_fault_point_reached_in_the_cluster_is_survived() {
    let mut crashed = Vec::new();
    for (i, point) in rustegon_txn::FAULT_POINTS.iter().enumerate() {
        for k in [2, 1] {
            let mut config = MultiRangeConfig::new(11 + i as u64, Isolation::Serializable, false);
            config.cross_range = true;
            config.crash_point = Some(((*point).to_owned(), k));
            let report = run_multi_range(&config).unwrap_or_else(|f| panic!("{point}: {f}"));
            if report.stats.cluster.fault_crashes == 1 {
                crashed.push(*point);
                if *point == "txn.pc.after_staging" {
                    // The STAGING record left behind is recovered by whoever meets its intents.
                    let hits = |p: &str| report.fault_hits.get(p).copied().unwrap_or_default();
                    assert!(
                        hits("txn.recover.before_decide") > 0,
                        "{:?}",
                        report.fault_hits
                    );
                }
                break;
            }
        }
    }
    eprintln!("crashed at {} txn points: {crashed:?}", crashed.len());
    // Every step of both commit protocols and of the pipelined writes.
    for point in rustegon_txn::FAULT_POINTS {
        if point.starts_with("txn.pc.")
            || point.starts_with("txn.commit1pc.")
            || point.starts_with("txn.write.")
        {
            assert!(
                crashed.contains(point),
                "{point} never crashed: {crashed:?}"
            );
        }
    }
}

/// PD-747 follow-up 2 (ADR-046, ADR-047): two gateways with schema lease caches, schema
/// changes during the run, network faults, restarts and fault points: every transaction that
/// committed after a change's drain point acted under the new version (or a later one), none
/// under a version not written yet; the multi-range checks hold too. Both isolation levels
/// that read through the cache.
#[test]
fn pd_747_schema_changes_under_faults_keep_the_two_version_invariant() {
    for isolation in [Isolation::Serializable, Isolation::Snapshot] {
        let total = sweep(&MultiRangeConfig::schema_changes(0, isolation, true));
        assert!(
            total.schema_changes > 0 && total.schema_checked > 0,
            "{total:?}"
        );
    }
}

/// Negative control of the checker: with lost drains not waited out, a gateway keeps acting
/// under the replaced version after the drain point, which the check reports.
#[test]
fn pd_747_schema_check_catches_a_drain_not_waited_out() {
    let start = env("RUSTEGON_SIM_SEED", 1);
    let caught = (start..start + 20).any(|seed| {
        let config = MultiRangeConfig {
            seed,
            schema_drain_waits: false,
            ..MultiRangeConfig::schema_changes(seed, Isolation::Serializable, false)
        };
        run_multi_range(&config).is_err_and(|f| f.what.contains("two-version invariant"))
    });
    assert!(caught, "no seed caught the missing wait");
}
