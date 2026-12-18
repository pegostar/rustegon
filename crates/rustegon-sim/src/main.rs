// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! `rustegon-sim`: runs simulation workloads over a range of seeds (testing-strategy.md §3).
//!
//! ```text
//! cargo run -p rustegon-sim -- --seeds 200 --workload all
//! cargo run -p rustegon-sim -- --workload rw-register-faults --isolation snapshot --seed 0x2a
//! ```
//!
//! Options: `--workload rw-register | rw-register-faults | index-build | multi-range |
//! multi-range-faults | split-merge | split-merge-faults | rebalance | rebalance-faults |
//! schema-changes | schema-changes-faults |
//! clock-skew | deadlock |
//! deadlock-faults | all` (default `all`, which runs every workload but the multi-range,
//! split-merge, clock-skew and deadlock ones; the deadlock workloads take `--txns N` as their
//! number of rounds, see `DeadlockConfig`; `index-build` ignores the isolation and register options;
//! `clock-skew` takes `--txns N` as its number of rounds, see `ClockSkewConfig`; the
//! multi-range workloads
//! take `--nodes N`, `--ranges N`, `--keys N`, `--txns N`, `--cross-range` and
//! `--crash-point NAME:K`, see `MultiRangeConfig`), `--isolation
//! serializable | snapshot | read-committed | all` (default `all`), `--seeds N` (default 20),
//! `--start-seed S` (default 1), `--seed S` (exactly one seed), `--registers N`, `--clients N`,
//! `--txns N`, `--no-io-restart` (see `RegisterConfig::io_restart`), `--raft`, `--replicas N` (see `RegisterConfig::raft`) `--failover` (see `RegisterConfig::failover`), `--bank` (see `RegisterConfig::bank`), `--snapshot` (see `RegisterConfig::snapshot`),
//! `--membership`, `--transfer` and `--disk-loss` (the `RegisterConfig` fields of those names),
//! `--no-wgl` (skip the linearizability check of `RegisterConfig::wgl`), `--leases` (leader
//! leases and the deposed-leader probe of `RegisterConfig::leases`), `--epoch-leases` (with
//! `--leases`: epoch leases over liveness records, `RegisterConfig::epoch_leases`, ADR-045; on
//! the multi-range workloads alone: `MultiRangeConfig::epoch_leases`, PD-740).
//! Seeds accept decimal or `0x`
//! hex. Every failure prints its seed and the command that reproduces it; the exit status is
//! non-zero if any seed failed.

use std::{
    error::Error,
    io::{self, Write},
    process::ExitCode,
};

use rustegon_sim::workload::{
    ClockSkewConfig, ClockSkewStats, DeadlockConfig, DeadlockStats, ISOLATIONS, IndexBuildConfig,
    IndexBuildReport, MultiRangeConfig, MultiRangeStats, RegisterConfig, RunStats, isolation_name,
    parse_isolation, run_clock_skew, run_deadlock, run_index_build, run_multi_range,
    run_rw_register,
};
use rustegon_txn::Isolation;

/// Parsed command line.
// One field per CLI flag.
#[allow(clippy::struct_excessive_bools)]
struct Args {
    faults: Vec<bool>,
    index_build: bool,
    /// The multi-range workload, with (`true`) or without faults.
    multi_range: Vec<bool>,
    /// The clock-skew workload (TC-TXN-009).
    clock_skew: bool,
    /// The deadlock workload (TC-TXN-006), with (`true`) or without faults.
    deadlock: Vec<bool>,
    nodes: Option<u64>,
    ranges: Option<u64>,
    keys: Option<u64>,
    cross_range: bool,
    /// The split-merge workloads (`MultiRangeConfig::split_merge`, TC-SHD-001…004).
    split_merge: bool,
    /// The rebalance workloads (`MultiRangeConfig::rebalance`, FR-SHD-003).
    rebalance: bool,
    /// The schema-change workloads (`MultiRangeConfig::schema_changes`, ADR-046, ADR-047).
    schema_changes: bool,
    crash_point: Option<(String, u64)>,
    isolations: Vec<Isolation>,
    start: u64,
    seeds: u64,
    registers: Option<u64>,
    clients: Option<usize>,
    txns: Option<usize>,
    io_restart: bool,
    raft: bool,
    replicas: u64,
    failover: bool,
    bank: bool,
    snapshot: bool,
    membership: bool,
    transfer: bool,
    disk_loss: bool,
    wgl: bool,
    leases: bool,
    epoch_leases: bool,
}

fn parse_u64(flag: &str, v: Option<String>) -> Result<u64, String> {
    let v = v.ok_or_else(|| format!("{flag} needs a value"))?;
    let parsed = match v.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => v.parse(),
    };
    parsed.map_err(|e| format!("{flag} {v}: {e}"))
}

fn parse_usize(flag: &str, v: Option<String>) -> Result<usize, String> {
    let n = parse_u64(flag, v)?;
    usize::try_from(n).map_err(|e| format!("{flag} {n}: {e}"))
}

// One arm per flag of the module docs.
#[allow(clippy::too_many_lines)]
fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        faults: vec![false, true],
        index_build: true,
        multi_range: vec![],
        deadlock: vec![],
        clock_skew: false,
        nodes: None,
        ranges: None,
        keys: None,
        cross_range: false,
        split_merge: false,
        rebalance: false,
        schema_changes: false,
        crash_point: None,
        isolations: ISOLATIONS.to_vec(),
        start: 1,
        seeds: 20,
        registers: None,
        clients: None,
        txns: None,
        io_restart: true,
        raft: false,
        replicas: 1,
        failover: false,
        bank: false,
        snapshot: false,
        membership: false,
        transfer: false,
        disk_loss: false,
        wgl: true,
        leases: false,
        epoch_leases: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--workload" => {
                let workload = it.next();
                args.clock_skew = workload.as_deref() == Some("clock-skew");
                args.split_merge = workload
                    .as_deref()
                    .is_some_and(|w| w.starts_with("split-merge"));
                args.rebalance = workload
                    .as_deref()
                    .is_some_and(|w| w.starts_with("rebalance"));
                args.schema_changes = workload
                    .as_deref()
                    .is_some_and(|w| w.starts_with("schema-changes"));
                args.deadlock = match workload.as_deref() {
                    Some("deadlock") => vec![false],
                    Some("deadlock-faults") => vec![true],
                    _ => vec![],
                };
                (args.faults, args.index_build, args.multi_range) = match workload.as_deref() {
                    Some("rw-register") => (vec![false], false, vec![]),
                    Some("rw-register-faults") => (vec![true], false, vec![]),
                    Some("index-build") => (vec![], true, vec![]),
                    // The split-merge workloads are multi-range runs (`args.split_merge`).
                    Some("multi-range" | "split-merge" | "rebalance" | "schema-changes") => {
                        (vec![], false, vec![false])
                    }
                    Some(
                        "multi-range-faults"
                        | "split-merge-faults"
                        | "rebalance-faults"
                        | "schema-changes-faults",
                    ) => (vec![], false, vec![true]),
                    Some("clock-skew" | "deadlock" | "deadlock-faults") => (vec![], false, vec![]),
                    Some("all") => (vec![false, true], true, vec![]),
                    other => return Err(format!("unknown workload {other:?}")),
                };
            }
            "--nodes" => args.nodes = Some(parse_u64(&flag, it.next())?),
            "--ranges" => args.ranges = Some(parse_u64(&flag, it.next())?),
            "--keys" => args.keys = Some(parse_u64(&flag, it.next())?),
            "--cross-range" => args.cross_range = true,
            "--crash-point" => {
                let v = it.next().unwrap_or_default();
                let (name, k) = v
                    .rsplit_once(':')
                    .ok_or_else(|| format!("--crash-point {v:?}: expected NAME:K"))?;
                args.crash_point = Some((name.to_owned(), parse_u64(&flag, Some(k.to_owned()))?));
            }
            "--isolation" => {
                let v = it.next().unwrap_or_default();
                args.isolations = if v == "all" {
                    ISOLATIONS.to_vec()
                } else {
                    vec![parse_isolation(&v).ok_or_else(|| format!("unknown isolation {v:?}"))?]
                };
            }
            "--seeds" => args.seeds = parse_u64(&flag, it.next())?,
            "--start-seed" => args.start = parse_u64(&flag, it.next())?,
            "--seed" => {
                args.start = parse_u64(&flag, it.next())?;
                args.seeds = 1;
            }
            "--registers" => args.registers = Some(parse_u64(&flag, it.next())?),
            "--clients" => args.clients = Some(parse_usize(&flag, it.next())?),
            "--txns" => args.txns = Some(parse_usize(&flag, it.next())?),
            "--no-io-restart" => args.io_restart = false,
            "--raft" => args.raft = true,
            "--replicas" => args.replicas = parse_u64(&flag, it.next())?,
            "--failover" => args.failover = true,
            "--bank" => args.bank = true,
            "--snapshot" => args.snapshot = true,
            "--membership" => args.membership = true,
            "--transfer" => args.transfer = true,
            "--disk-loss" => args.disk_loss = true,
            "--no-wgl" => args.wgl = false,
            "--leases" => args.leases = true,
            "--epoch-leases" => args.epoch_leases = true,
            other => return Err(format!("unknown option {other:?} (see crate docs)")),
        }
    }
    Ok(args)
}

/// Runs the `index-build` workload over the seed range; returns the number of failed seeds.
fn run_index_builds(args: &Args, out: &mut impl Write) -> Result<u64, Box<dyn Error>> {
    let (mut failures, mut passed, mut public) = (0u64, 0u64, 0u64);
    let mut total = IndexBuildReport::default();
    for seed in args.start..args.start.saturating_add(args.seeds) {
        match run_index_build(&IndexBuildConfig::new(seed)) {
            Ok(r) => {
                passed += 1;
                public += u64::from(r.public);
                total.steps += r.steps;
                total.writes += r.writes;
                total.rejected += r.rejected;
                total.reopens += r.reopens;
            }
            Err(failure) => {
                failures += 1;
                writeln!(out, "FAIL {failure}")?;
            }
        }
    }
    writeln!(
        out,
        "index-build: {passed}/{} seeds passed ({public} public); steps {}, writes {}, \
         rejected {}, reopens {}",
        args.seeds, total.steps, total.writes, total.rejected, total.reopens
    )?;
    out.flush()?;
    Ok(failures)
}

/// Runs the multi-range workloads over the seed range and isolation levels; returns the number
/// of failed seeds.
fn run_multi_ranges(args: &Args, out: &mut impl Write) -> Result<u64, Box<dyn Error>> {
    let mut failures = 0u64;
    for &faults in &args.multi_range {
        for &isolation in &args.isolations {
            let (mut passed, mut total) = (0u64, MultiRangeStats::default());
            for seed in args.start..args.start.saturating_add(args.seeds) {
                let mut config = if args.schema_changes {
                    MultiRangeConfig::schema_changes(seed, isolation, faults)
                } else if args.rebalance {
                    MultiRangeConfig::rebalance(seed, isolation, faults)
                } else if args.split_merge {
                    MultiRangeConfig::split_merge(seed, isolation, faults)
                } else {
                    MultiRangeConfig::new(seed, isolation, faults)
                };
                config.nodes = args.nodes.unwrap_or(config.nodes);
                config.ranges = args.ranges.unwrap_or(config.ranges);
                config.keys = args.keys.unwrap_or(config.keys);
                config.txns = args.txns.unwrap_or(config.txns);
                config.cross_range |= args.cross_range;
                config.crash_point.clone_from(&args.crash_point);
                config.epoch_leases = args.epoch_leases;
                match run_multi_range(&config) {
                    Ok(report) => {
                        passed += 1;
                        total.add(&report.stats);
                    }
                    Err(failure) => {
                        failures += 1;
                        writeln!(out, "FAIL {failure}")?;
                    }
                }
            }
            let name = if args.schema_changes {
                MultiRangeConfig::schema_changes(0, isolation, faults)
            } else if args.rebalance {
                MultiRangeConfig::rebalance(0, isolation, faults)
            } else if args.split_merge {
                MultiRangeConfig::split_merge(0, isolation, faults)
            } else {
                MultiRangeConfig::new(0, isolation, faults)
            }
            .workload_name();
            writeln!(
                out,
                "{name} {}: {passed}/{} seeds passed; {total:?}",
                isolation_name(isolation),
                args.seeds
            )?;
            out.flush()?;
        }
    }
    Ok(failures)
}

/// Runs the clock-skew workload over the seed range and isolation levels; returns the number of
/// failed seeds.
fn run_clock_skews(args: &Args, out: &mut impl Write) -> Result<u64, Box<dyn Error>> {
    let mut failures = 0u64;
    if !args.clock_skew {
        return Ok(0);
    }
    for &isolation in &args.isolations {
        let (mut passed, mut total) = (0u64, ClockSkewStats::default());
        for seed in args.start..args.start.saturating_add(args.seeds) {
            let mut config = ClockSkewConfig::new(seed, isolation);
            config.rounds = args.txns.unwrap_or(config.rounds);
            match run_clock_skew(&config) {
                Ok(stats) => {
                    passed += 1;
                    total.add(&stats);
                }
                Err(failure) => {
                    failures += 1;
                    writeln!(out, "FAIL {failure}")?;
                }
            }
        }
        writeln!(
            out,
            "clock-skew {}: {passed}/{} seeds passed; {total:?}",
            isolation_name(isolation),
            args.seeds
        )?;
        out.flush()?;
    }
    Ok(failures)
}

/// Runs the deadlock workloads over the seed range and isolation levels; returns the number of
/// failed seeds.
fn run_deadlocks(args: &Args, out: &mut impl Write) -> Result<u64, Box<dyn Error>> {
    let mut failures = 0u64;
    for &faults in &args.deadlock {
        for &isolation in &args.isolations {
            let (mut passed, mut total) = (0u64, DeadlockStats::default());
            for seed in args.start..args.start.saturating_add(args.seeds) {
                let mut config = DeadlockConfig::new(seed, isolation, faults);
                config.rounds = args.txns.unwrap_or(config.rounds);
                match run_deadlock(&config) {
                    Ok(stats) => {
                        passed += 1;
                        total.add(&stats);
                    }
                    Err(failure) => {
                        failures += 1;
                        writeln!(out, "FAIL {failure}")?;
                    }
                }
            }
            let name = DeadlockConfig::new(0, isolation, faults).workload_name();
            let summary = total.detection_summary();
            total.detections.clear();
            writeln!(
                out,
                "{name} {}: {passed}/{} seeds passed; {summary}; {total:?}",
                isolation_name(isolation),
                args.seeds
            )?;
            out.flush()?;
        }
    }
    Ok(failures)
}

fn main() -> Result<ExitCode, Box<dyn Error>> {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            writeln!(io::stderr(), "rustegon-sim: {msg}")?;
            return Ok(ExitCode::from(2));
        }
    };
    let mut out = io::stdout().lock();
    let mut failures = 0u64;
    for &faults in &args.faults {
        for &isolation in &args.isolations {
            let mut total = RunStats::default();
            let mut passed = 0u64;
            for seed in args.start..args.start.saturating_add(args.seeds) {
                let mut config = RegisterConfig::new(seed, isolation, faults);
                config.registers = args.registers.unwrap_or(config.registers);
                config.clients = args.clients.unwrap_or(config.clients);
                config.txns = args.txns.unwrap_or(config.txns);
                config.io_restart = args.io_restart;
                config.raft = args.raft;
                config.replicas = args.replicas;
                config.failover = args.failover;
                config.bank = args.bank;
                config.snapshot = args.snapshot;
                config.membership = args.membership;
                config.transfer = args.transfer;
                config.disk_loss = args.disk_loss;
                config.wgl = args.wgl;
                config.leases = args.leases;
                config.epoch_leases = args.epoch_leases;
                match run_rw_register(&config) {
                    Ok(report) => {
                        passed += 1;
                        total.add(&report.stats);
                    }
                    Err(failure) => {
                        failures += 1;
                        writeln!(out, "FAIL {failure}")?;
                    }
                }
            }
            let name = RegisterConfig::new(0, isolation, faults).workload_name();
            writeln!(
                out,
                "{name} {}: {passed}/{} seeds passed; {total:?}",
                isolation_name(isolation),
                args.seeds
            )?;
            out.flush()?;
        }
    }
    if args.index_build {
        failures += run_index_builds(&args, &mut out)?;
    }
    failures += run_multi_ranges(&args, &mut out)?;
    failures += run_clock_skews(&args, &mut out)?;
    failures += run_deadlocks(&args, &mut out)?;
    Ok(if failures == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}
