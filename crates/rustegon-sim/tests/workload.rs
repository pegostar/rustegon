// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! TC-TXN-001 (FR-TXN-001/002), single-range part: Elle rw-register histories of the M2
//! coordinator, checked at the strongest model of each isolation level, without and with seeded
//! faults (crash points, power cuts, `EIO`, restarts, pauses, timeouts).
//!
//! Scale: `RUSTEGON_SIM_SEEDS` seeds per test (default 10), starting at `RUSTEGON_SIM_SEED`
//! (default 1). A failure names the seed and the `cargo run -p rustegon-sim` command that
//! reproduces it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rustegon_sim::workload::{RegisterConfig, RunStats, run_rw_register};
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

/// Runs the configured seeds; panics with the reproduction command on the first failure.
fn sweep(isolation: Isolation, faults: bool) -> RunStats {
    sweep_on(isolation, faults, false)
}

fn sweep_on(isolation: Isolation, faults: bool, raft: bool) -> RunStats {
    sweep_replicas(isolation, faults, raft, 1)
}

fn sweep_replicas(isolation: Isolation, faults: bool, raft: bool, replicas: u64) -> RunStats {
    sweep_cluster(isolation, faults, raft, replicas, false)
}

fn sweep_cluster(
    isolation: Isolation,
    faults: bool,
    raft: bool,
    replicas: u64,
    failover: bool,
) -> RunStats {
    sweep_with(isolation, faults, |config| {
        config.raft = raft;
        config.replicas = replicas;
        config.failover = failover;
    })
}

fn sweep_with(
    isolation: Isolation,
    faults: bool,
    configure: impl Fn(&mut RegisterConfig),
) -> RunStats {
    sweep_from(1, isolation, faults, configure)
}

/// [`sweep_with`] from seed `first` unless `RUSTEGON_SIM_SEED` says otherwise.
fn sweep_from(
    first: u64,
    isolation: Isolation,
    faults: bool,
    configure: impl Fn(&mut RegisterConfig),
) -> RunStats {
    let start = env("RUSTEGON_SIM_SEED", first);
    let seeds = env("RUSTEGON_SIM_SEEDS", 10);
    let mut total = RunStats::default();
    for seed in start..start + seeds {
        let mut config = RegisterConfig::new(seed, isolation, faults);
        configure(&mut config);
        match run_rw_register(&config) {
            Ok(report) => {
                assert!(
                    report.stats.committed > 0,
                    "seed {seed:#x}: nothing committed"
                );
                total.add(&report.stats);
            }
            Err(failure) => panic!("{failure}"),
        }
    }
    total
}

#[test]
fn tc_txn_001_rw_register_serializable() {
    let s = sweep(Isolation::Serializable, false);
    assert_eq!(s.crashes, 0);
    assert!(s.conflict_restarts > 0, "no contention: {s:?}");
}

#[test]
fn tc_txn_001_rw_register_snapshot() {
    let s = sweep(Isolation::Snapshot, false);
    assert!(s.conflict_restarts > 0, "no contention: {s:?}");
}

#[test]
fn tc_txn_001_rw_register_read_committed() {
    let s = sweep(Isolation::ReadCommitted, false);
    assert!(s.committed > 0);
}

/// The fault mix must actually fire across the default seeds, or the test proves nothing.
fn assert_faults_exercised(s: &RunStats) {
    assert!(s.crashes > 0, "no power cut: {s:?}");
    assert!(s.process_restarts > 0, "no restart: {s:?}");
    assert!(s.crash_points + s.io_faults > 0, "no armed fault: {s:?}");
    // PD-121: interrupted writers were found by their persisted record and aborted.
    assert!(
        s.orphans_aborted > 0,
        "no orphan aborted at a reopen: {s:?}"
    );
}

#[test]
fn tc_txn_001_rw_register_faults_serializable() {
    assert_faults_exercised(&sweep(Isolation::Serializable, true));
}

#[test]
fn tc_txn_001_rw_register_faults_snapshot() {
    assert_faults_exercised(&sweep(Isolation::Snapshot, true));
}

#[test]
fn tc_txn_001_rw_register_faults_read_committed() {
    assert_faults_exercised(&sweep(Isolation::ReadCommitted, true));
}

/// Regression (NFR-REL-003): after an `EIO` on the Raft log's sync, a process restart followed
/// later by a power cut made the log store unopenable (`RGN-5002`, torn record in a segment
/// that is not the last one) until `LogStore::open` synced the recovered segments.
#[test]
fn tc_txn_004_logstore_unsynced_tail_after_eio_restart() {
    let mut config = RegisterConfig::new(0xa, Isolation::Serializable, true);
    config.io_restart = true;
    if let Err(failure) = run_rw_register(&config) {
        panic!("{failure}");
    }
}

/// Reproducibility (ADR-029): the same seed yields the same history and the same counters.
#[test]
fn tc_txn_001_rw_register_seed_is_reproducible() {
    for (seed, isolation) in [
        (11, Isolation::Serializable),
        (12, Isolation::Snapshot),
        (13, Isolation::ReadCommitted),
    ] {
        let config = RegisterConfig::new(seed, isolation, true);
        let a = run_rw_register(&config).unwrap_or_else(|f| panic!("{f}"));
        let b = run_rw_register(&config).unwrap_or_else(|f| panic!("{f}"));
        assert_eq!(a.stats, b.stats, "seed {seed}: counters differ");
        assert_eq!(a.history, b.history, "seed {seed}: histories differ");
    }
}

/// Sensitivity: the workload's histories are strong enough for the checker to see the anomalies
/// the weaker levels permit (TC-TXN-003 flavour): some SNAPSHOT history violates SERIALIZABLE
/// (write skew) and some READ COMMITTED history violates SNAPSHOT. Searches seeds in order and
/// stops at the first hit, so it stays fast while the hit seed is small.
#[test]
fn tc_txn_001_rw_register_weaker_levels_show_their_anomalies() {
    use rustegon_sim::checker::{self, AnomalyKind, CheckOptions, ConsistencyModel};
    for (isolation, stronger, expected) in [
        (
            Isolation::Snapshot,
            ConsistencyModel::Serializable,
            AnomalyKind::G2Item,
        ),
        (
            Isolation::ReadCommitted,
            ConsistencyModel::Snapshot,
            AnomalyKind::GSingle,
        ),
    ] {
        let hit = (1..=200).find(|&seed| {
            let report = run_rw_register(&RegisterConfig::new(seed, isolation, false))
                .unwrap_or_else(|f| panic!("{f}"));
            let stricter = checker::check(&report.history, &CheckOptions::new(stronger)).unwrap();
            stricter.forbidden_kinds().contains(&expected)
        });
        assert!(
            hit.is_some(),
            "no {isolation:?} history shows {expected:?} under {stronger:?}"
        );
        eprintln!("{isolation:?}: {expected:?} under {stronger:?} at seed {hit:?}");
    }
}

/// The same workloads with the range served by a Raft group of one voter (`RaftReplica`,
/// FR-REP-001): the transaction layer, the isolation checker and the fault injection run
/// unchanged on the M5 replica.
#[test]
fn fr_rep_001_rw_register_on_a_raft_replica() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        sweep_on(isolation, false, true);
    }
}

#[test]
fn fr_rep_001_rw_register_faults_on_a_raft_replica() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        assert_faults_exercised(&sweep_on(isolation, true, true));
    }
}

/// Three voters: the replica on the faulted disk leads and coordinates, every commit needs a
/// second replica, and after each crash the leadership comes back to the reopened node.
#[test]
fn fr_rep_001_rw_register_on_three_replicas() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        sweep_replicas(isolation, false, true, 3);
    }
}

#[test]
fn fr_rep_001_rw_register_faults_on_three_replicas() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        // Twice the seeds: a partition is drawn once in a thousand steps, and a transaction that
        // buffers its writes takes fewer of them (ADR-056).
        let mut stats = sweep_replicas(isolation, true, true, 3);
        stats.add(&sweep_from(11, isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
        }));
        assert_faults_exercised(&stats);
        // The coordinator's replica was cut off and the leadership moved away from it.
        assert!(stats.partitions > 0, "no partition: {stats:?}");
        assert!(
            stats.leader_moves > 0,
            "the leadership never moved: {stats:?}"
        );
    }
}

/// Regression, PD-271: with three replicas and a network losing 3 % of the messages, seed 0x10e
/// at read committed once ended with "committed transaction 31 has persisted outcome Aborted
/// after reopen". The commit of 31 answered RGN-2006 and stayed in the log unapplied; the
/// reopened home replica led before applying it, the status check read the expired PENDING
/// record and proposed its abort, which Raft then applied after the commit.
#[test]
fn fr_rep_001_three_replicas_message_loss_seed_0x10e() {
    let mut config = RegisterConfig::new(0x10e, Isolation::ReadCommitted, true);
    config.raft = true;
    config.replicas = 3;
    if let Err(failure) = run_rw_register(&config) {
        panic!("{failure}");
    }
}

/// TC-REP-001 / TC-REP-002 (AC-CON-004, AC-REP-001 for the register half): the coordinator's
/// node is killed (power cut or restart, at seeded points including right after an
/// acknowledgement), cut off, or loses writes to I/O errors; the coordinator then reopens on
/// whichever replica leads, while the network loses messages and the other replicas crash.
/// Two checkers run on every history: Elle at the strongest model of each level (strict
/// serializability at SERIALIZABLE), and at SERIALIZABLE the WGL linearizability check of every
/// register (PD-352: complete where Elle is not, e.g. a stale read after two acknowledged blind
/// writes); every reopen checks that no acknowledged write was lost and no committed
/// transaction is reported aborted. All clients use the current leader's coordinator: reads
/// through a deposed leader are not part of these histories (PD-352); TC-REP-016 below adds
/// them with a second coordinator.
#[test]
fn tc_rep_001_rw_register_linearizable_under_leader_kills_with_failover() {
    // Partitions are drawn at 1 per mille per pump: ten seeds of one level may draw none (they
    // did once appends carried several entries and runs got shorter, PD-440), so they are
    // required over the whole sweep.
    let mut partitions = 0;
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_cluster(isolation, true, true, 3, true);
        assert_faults_exercised(&stats);
        // WGL ran on every SERIALIZABLE history and decided every register.
        if isolation == Isolation::Serializable {
            assert!(stats.wgl_operations > stats.committed, "{stats:?}");
        } else {
            assert_eq!(stats.wgl_operations, 0, "{stats:?}");
        }
        assert_eq!(stats.wgl_undecided, 0, "{stats:?}");
        assert!(
            stats.leader_moves > 0,
            "the coordinator never moved: {stats:?}"
        );
        partitions += stats.partitions;
    }
    assert!(partitions > 0, "no partition at any level");
}

/// TC-REP-001, sensitivity of the two checkers on the workload's own histories (PD-352). To
/// each TC-REP-001 history a stale read is appended: a read invoked after everything else
/// was acknowledged (the final recovery read included) that returns a committed value which
/// is not the register's last. WGL must reject every one of them. Elle must miss at least one
/// (a value overwritten by a blind write, which it cannot order): that is the gap WGL closes,
/// and it shows the workload generates the blind writes the check needs.
#[test]
fn tc_rep_001_wgl_rejects_stale_reads_elle_misses_on_workload_histories() {
    use rustegon_sim::checker::{
        self, CheckOptions, ConsistencyModel, DEFAULT_MAX_CONFIGURATIONS, History, Op, Outcome, Txn,
    };
    let (mut mutations, mut missed_by_elle) = (0, 0);
    for seed in 1..=3 {
        let mut config = RegisterConfig::new(seed, Isolation::Serializable, true);
        config.raft = true;
        config.replicas = 3;
        config.failover = true;
        let report = run_rw_register(&config).unwrap_or_else(|f| panic!("{f}"));
        let wgl = report.linearizability.expect("WGL runs at SERIALIZABLE");
        assert!(wgl.undecided.is_empty(), "seed {seed}: {wgl:?}");
        let txns = &report.history.txns;
        let committed = || txns.iter().filter(|t| t.outcome == Outcome::Ok);
        // The last transaction is the final recovery read of every register.
        let last = txns.last().expect("non-empty history");
        let end = last.time.and_then(|t| t.end).expect("acknowledged");
        let next_id = txns.iter().map(|t| t.id).max().unwrap_or(0) + 1;
        let stale: Vec<(u64, u64)> = committed()
            .flat_map(|t| &t.ops)
            .filter_map(|op| match *op {
                Op::Write { key, value } => Some((key, value)),
                _ => None,
            })
            .filter(|&(key, value)| !last.ops.contains(&Op::read_register(key, Some(value))))
            .collect();
        for (key, value) in stale {
            // Skip the values no transaction could read: overwritten by their own writer.
            let visible = committed().any(|t| {
                let mut writes = t.ops.iter().filter_map(|op| match *op {
                    Op::Write { key: k, value } if k == key => Some(value),
                    _ => None,
                });
                writes.next_back() == Some(value)
            });
            if !visible {
                continue;
            }
            let mut mutated = txns.clone();
            let read = vec![Op::read_register(key, Some(value))];
            mutated.push(Txn::new(next_id, Outcome::Ok, read).with_time(end + 1, Some(end + 2)));
            let mutated = History::new(mutated);
            let wgl = checker::check_linearizability(&mutated, DEFAULT_MAX_CONFIGURATIONS).unwrap();
            assert!(wgl.undecided.is_empty(), "seed {seed}: {wgl:?}");
            assert!(
                !wgl.is_valid(),
                "seed {seed}: WGL accepted a final read of {value} on {key}"
            );
            let options = CheckOptions::new(ConsistencyModel::StrictSerializable);
            let elle = checker::check(&mutated, &options).unwrap();
            mutations += 1;
            missed_by_elle += u32::from(elle.is_valid());
        }
    }
    assert!(mutations > 0, "no stale read to try");
    assert!(
        missed_by_elle > 0,
        "Elle caught all {mutations} stale reads"
    );
    eprintln!("stale reads: {mutations} rejected by WGL, {missed_by_elle} of them missed by Elle");
}

/// TC-REP-002 / AC-REP-001, bank half: transfers between accounts on three replicas with
/// coordinator failover, leader kills, partitions, message loss and peer crashes. At SNAPSHOT
/// and SERIALIZABLE every committed read of all accounts and every recovery read sums to the
/// constant total (`RegisterConfig::bank`); acknowledged transfers survive every reopen (the
/// durability check of the register harness), and Elle checks the history.
#[test]
fn tc_rep_002_bank_sum_constant_under_leader_kills_with_failover() {
    for isolation in [Isolation::Snapshot, Isolation::Serializable] {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.bank = true;
        });
        assert_faults_exercised(&stats);
        assert!(
            stats.leader_moves > 0,
            "the coordinator never moved: {stats:?}"
        );
    }
}

/// The bank variant on one node without faults: transfers contend, the sum holds.
#[test]
fn tc_txn_001_bank_sum_constant_single_node() {
    for isolation in [Isolation::Snapshot, Isolation::Serializable] {
        let stats = sweep_with(isolation, false, |config| config.bank = true);
        assert!(stats.conflict_restarts > 0, "no contention: {stats:?}");
    }
}

/// TC-REP-004: snapshot install under load. Three replicas with coordinator failover and the
/// usual faults; the leader keeps only a few entries for a lagging follower, and replicas other
/// than the coordinator's go down for hundreds of pumps while the writes go on, so the log is
/// purged past them and they come back by installing a snapshot (`RegisterConfig::snapshot`).
/// The checker, the durability check of every reopen and the final convergence (same applied
/// position, same data on every replica) must stay green. Leaders generate most snapshots into
/// encrypted staging files (PD-296), and some installs fail on an injected `EIO` of the
/// receiver's disk: the range reopens alone and catches up (PD-310 (c)).
#[test]
fn tc_rep_004_snapshot_install_under_load_with_failover() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.snapshot = true;
        });
        assert!(stats.outages > 0, "no outage: {stats:?}");
        assert!(stats.snapshots > 0, "no snapshot installed: {stats:?}");
        // PD-296: leaders generate past a small threshold into encrypted staging files.
        assert!(stats.staged_snapshots > 0, "no staged snapshot: {stats:?}");
        // PD-310 (c): failed installs reopen the range alone; convergence proves recovery.
        assert!(stats.failed_installs > 0, "no failed install: {stats:?}");
    }
}

/// TC-REP-007: the log is never truncated past what a replica holds in SSTs — checked on every
/// node after every pump (log start against the durable index, refused purges), and end to end
/// by every crash and reopen (an open refuses a log purged past the engine). Bank variant, so
/// that the sum also checks every recovery read after snapshots.
#[test]
fn tc_rep_007_log_never_purged_past_flushed_state_bank() {
    let stats = sweep_with(Isolation::Serializable, true, |config| {
        config.raft = true;
        config.replicas = 3;
        config.bank = true;
        config.snapshot = true;
    });
    assert!(stats.snapshots > 0, "no snapshot installed: {stats:?}");
    assert!(stats.crashes > 0, "no power cut: {stats:?}");
}

/// TC-REP-003: membership changes during writes. While register transactions run on three
/// replicas with coordinator failover and the usual faults (leader kills, partitions, message
/// loss, peer crashes), a new replica on an empty disk is added as a learner and then swapped
/// in for a voter by joint consensus (`AddVoter` + `Remove`), a few times per run
/// (`RegisterConfig::membership`). Elle checks the history at the strongest model of each
/// level, every reopen checks that no acknowledged write was lost, and at the end every
/// replica of the final configuration holds the same data at the same log position.
#[test]
fn tc_rep_003_membership_change_during_writes_with_failover() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.membership = true;
        });
        assert_faults_exercised(&stats);
        assert!(stats.replacements > 0, "no membership change: {stats:?}");
        assert!(
            stats.leader_moves > 0,
            "the coordinator never moved: {stats:?}"
        );
    }
}

/// TC-REP-003, bank half and without failover: the coordinator stays on its replica, which is
/// never the one replaced; the sum of the accounts holds through every membership change.
#[test]
fn tc_rep_003_membership_change_during_bank_transfers() {
    for isolation in [Isolation::Snapshot, Isolation::Serializable] {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.bank = true;
            config.membership = true;
        });
        assert!(stats.replacements > 0, "no membership change: {stats:?}");
    }
}

/// TC-REP-008: leader transfer under load. Now and then the leader is asked to hand its
/// leadership to another voter while register transactions run (`RegisterConfig::transfer`);
/// the coordinator's proposals then fail on the deposed leader (`RGN-3001`, or `RGN-2006` for a
/// commit in flight) and it reopens on the new one. Elle and the durability check of every
/// reopen must stay green: a transfer loses no acknowledged write and admits no stale read.
#[test]
fn tc_rep_008_leader_transfer_under_load_with_failover() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.transfer = true;
        });
        assert_faults_exercised(&stats);
        assert!(stats.leader_transfers > 0, "no transfer: {stats:?}");
        assert!(
            stats.leader_moves > 0,
            "the coordinator never moved: {stats:?}"
        );
    }
}

/// TC-REP-008, bank half and without failover: after a transfer the leadership is handed back
/// to the coordinator's replica (a second transfer), and the sum of the accounts holds.
#[test]
fn tc_rep_008_leader_transfer_during_bank_transfers() {
    for isolation in [Isolation::Snapshot, Isolation::Serializable] {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.bank = true;
            config.transfer = true;
        });
        assert!(stats.leader_transfers > 0, "no transfer: {stats:?}");
    }
}

/// TC-REP-009: learner promotion. As TC-REP-003 with the leader keeping only a few entries
/// (`RegisterConfig::snapshot`), so that the log a new learner needs is purged: it is caught up
/// by a snapshot, promoted only once it applied nearly all of the leader's log, and votes from
/// then on. The checkers and the final convergence must stay green.
#[test]
fn tc_rep_009_learner_caught_up_by_snapshot_then_promoted() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.membership = true;
            config.snapshot = true;
        });
        assert!(
            stats.snapshot_promotions > 0,
            "no learner promoted after a snapshot: {stats:?}"
        );
        assert!(stats.snapshots > 0, "no snapshot installed: {stats:?}");
    }
}

/// AC-REP-001, disk half (TC-REP-002 with whole-disk loss; replication.md §9): one replica at a
/// time loses its whole disk under load, the coordinator's own replica (which led) included.
/// The replica never comes back under its id: it is removed from the group and a new replica
/// on an empty disk is rebuilt by a snapshot and promoted in its place
/// (`RegisterConfig::disk_loss`). Register half: Elle at every level, and every reopen checks
/// that no acknowledged write was lost.
#[test]
fn ac_rep_001_no_acknowledged_write_lost_with_whole_disk_loss_register() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.snapshot = true;
            config.disk_loss = true;
        });
        assert_disk_losses_exercised(&stats);
    }
}

/// AC-REP-001, disk half, bank: the sum of the accounts is constant in every committed read of
/// all accounts and after every reopen while replicas lose their disks.
#[test]
fn ac_rep_001_no_acknowledged_write_lost_with_whole_disk_loss_bank() {
    for isolation in [Isolation::Snapshot, Isolation::Serializable] {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.snapshot = true;
            config.bank = true;
            config.disk_loss = true;
        });
        assert_disk_losses_exercised(&stats);
    }
}

/// TC-REP-016 (FR-CON-001 `linearizable`, FR-REP-004; replication.md §4) under the transaction
/// workload: the group runs under leader leases with node clocks up to 16 ms apart. When the
/// leaseholder is cut off and stalled, another replica takes the lease over once it expired, a
/// second coordinator on that replica commits a blind write, and the same register is read
/// through the first coordinator, still open on the deposed leaseholder: every such read is
/// refused. Both coordinators' transactions are in the one history, which passes Elle and the
/// WGL linearizability check (a read served there would be a stale read after an acknowledged
/// write; with the lease clock rule removed, WGL and Elle reject these histories).
#[test]
fn tc_rep_016_deposed_leaseholder_refuses_reads_while_a_second_coordinator_writes() {
    let stats = sweep_with(Isolation::Serializable, true, |config| {
        config.raft = true;
        config.replicas = 3;
        config.failover = true;
        config.leases = true;
    });
    assert_faults_exercised(&stats);
    assert!(stats.deposed_probes > 0, "no probe: {stats:?}");
    assert_eq!(stats.deposed_reads_served, 0, "{stats:?}");
    assert_eq!(
        stats.deposed_reads_refused, stats.deposed_probes,
        "{stats:?}"
    );
    assert!(stats.wgl_operations > stats.committed, "{stats:?}");
    assert_eq!(stats.wgl_undecided, 0, "{stats:?}");
    assert!(stats.leader_moves > 0, "{stats:?}");
}

/// TC-REP-016 under epoch leases (ADR-045, DEC-038; FR-REP-004): as above, with the data
/// range under leases tied to liveness epochs heartbeated into a table standing for range 1
/// (PD-682). The cut-off holder cannot heartbeat; the majority side increments its epoch once
/// its record expired and only then takes the lease over; the deposed holder refuses every
/// probe read, and the histories pass Elle and WGL.
#[test]
fn tc_rep_016_epoch_leases_deposed_holder_refuses_reads_after_the_increment() {
    // Seeds 11..=20 probe three times (the default 1..=10 never stalls a cut-off holder long
    // enough for a probe under epoch leases).
    let stats = sweep_from(11, Isolation::Serializable, true, |config| {
        config.raft = true;
        config.replicas = 3;
        config.failover = true;
        config.leases = true;
        config.epoch_leases = true;
    });
    assert_faults_exercised(&stats);
    assert!(stats.deposed_probes > 0, "no probe: {stats:?}");
    assert!(stats.epoch_increments >= stats.deposed_probes, "{stats:?}");
    assert_eq!(stats.deposed_reads_served, 0, "{stats:?}");
    assert_eq!(
        stats.deposed_reads_refused, stats.deposed_probes,
        "{stats:?}"
    );
    assert_eq!(stats.wgl_undecided, 0, "{stats:?}");
}

/// TC-REP-008 under leases (replication.md §4 "Transfer with a leader transfer"): the lease
/// moves with the requested leader transfers while the transactions run, at every isolation
/// level, with the probe of TC-REP-016 and the usual faults.
#[test]
fn tc_rep_008_leader_transfer_under_leases_with_failover() {
    for isolation in rustegon_sim::workload::ISOLATIONS {
        let stats = sweep_with(isolation, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.transfer = true;
            config.leases = true;
        });
        assert!(stats.leader_transfers > 0, "no transfer: {stats:?}");
        assert_eq!(stats.deposed_reads_served, 0, "{stats:?}");
        assert_eq!(stats.wgl_undecided, 0, "{stats:?}");
    }
}

/// TC-REP-006 under the transaction workload (replication.md §5): the coordinator's replica
/// publishes closed timestamps while transactions run, the lease moves with leader transfers
/// and failovers, nodes crash and restart; every replica checks at every apply that no
/// committed version lands at or below a closed timestamp it applied and that none goes back
/// (the run fails otherwise), the home replica's closed timestamp never goes back across
/// reopens, and Elle and WGL judge the histories. Register and bank, serializable.
#[test]
fn tc_rep_006_closed_timestamps_hold_across_lease_transfers_and_failover() {
    for bank in [false, true] {
        let stats = sweep_with(Isolation::Serializable, true, |config| {
            config.raft = true;
            config.replicas = 3;
            config.failover = true;
            config.transfer = true;
            config.leases = true;
            config.bank = bank;
        });
        assert!(stats.closed_published > 0, "nothing published: {stats:?}");
        assert!(stats.leader_transfers > 0, "no transfer: {stats:?}");
        assert!(stats.leader_moves > 0, "no failover: {stats:?}");
        assert!(stats.crashes > 0, "no crash: {stats:?}");
    }
}

fn assert_disk_losses_exercised(stats: &RunStats) {
    assert!(
        stats.home_disk_losses > 0,
        "the coordinator's replica never lost its disk: {stats:?}"
    );
    assert!(
        stats.disk_losses > stats.home_disk_losses,
        "no other replica lost its disk: {stats:?}"
    );
    // The lost replicas were replaced by ones rebuilt from a snapshot.
    assert!(
        stats.snapshot_promotions > 0,
        "no rebuilt replica: {stats:?}"
    );
    assert!(stats.crashes > 0, "no power cut: {stats:?}");
}
