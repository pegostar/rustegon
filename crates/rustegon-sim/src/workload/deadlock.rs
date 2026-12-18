// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Distributed deadlock workload (TC-TXN-006, AC-TXN-007; transaction-management.md §5.2,
//! §13.4; PD-448 (a), PD-560…PD-564).
//!
//! # System under test
//! Three ranges (`LocalReplica`s over one engine on a [`SimFileSystem`]), one evaluator each,
//! routed by **one** `StaticRouter` shared by three coordinators (one HLC, own registries): no
//! coordinator sees the others' live transactions, so a cycle spanning them is found only by
//! the probes of `rustegon_txn::deadlock`.
//!
//! # Workload
//! `rounds` rounds of list-append transactions. In a **cycle** round, 2 or 3 members, each on a
//! seeded coordinator, first read and append their own key (each in another range), then all
//! at once read and append the next member's key and commit: a wait-for cycle across ranges and
//! coordinators. In a **chain** round (negative control) the last member does not wait; it
//! commits after a pause, so the others only queue behind it.
//!
//! # Faults (`faults`)
//! Per round, seeded: probe loss (about half the probe hops lost, on every member's thread);
//! a lease move (every hop lost until every range has forgotten its wait states, then
//! republished, as a range whose lease moved starts empty); a crash of the victim's coordinator
//! while it cleans up (`txn.rollback.before_range` crashes, the handle is never dropped, the
//! coordinator is replaced): its intents stay behind a `PENDING` record that expires after
//! `LIVENESS`, when the survivors push it (§5.1).
//!
//! # Checks
//! - A cycle round has exactly one `RGN-2005 deadlock` error, from the member the §5.2 rule
//!   picks (equal priorities: the youngest, the last to begin), detected within
//!   [`MAX_DETECTION`] of the last member's blocking call; a chain round has none.
//! - No error other than a definite abort (`Internal` would mean a member was aborted behind
//!   its coordinator's back).
//! - The whole history (with a final read of every key) passes Elle at the models of the
//!   isolation level; every committed append is in its key's final list, no failed one is.
//!
//! # Determinism
//! Unlike the other workloads, members are OS threads: the coordinator's waits block, and the
//! wait-for cycle needs every member waiting at once. The seed fixes the plan and the faults;
//! the interleaving and the measured times are the scheduler's.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::PathBuf,
    rc::Rc,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use rustegon_cluster::{LocalReplica, LocalReplicaConfig};
use rustegon_mvcc::{Hlc, Replica, VersionValue};
use rustegon_raft::LogStoreOptions;
use rustegon_sim_api::{Clock, FaultAction, FaultHook, SystemClock, fault};
use rustegon_txn::{
    Isolation, PROBE_LOST_POINT, RangeEvaluator, RangeRouter, StaticRouter, Txn as TxnHandle,
    TxnConfig, TxnCoordinator, TxnError, TxnOptions,
};

use super::{
    isolation_name, models,
    rng::{SimRng, mix},
    store::open_engine,
};
use crate::{
    SimFileSystem,
    checker::{self, CheckOptions, History, Op, Outcome, Txn, Value},
};

/// Ranges of the store.
const RANGES: u64 = 3;
/// List keys per range.
const KEYS: u64 = 2;
/// Coordinators sharing the router.
const COORDINATORS: u64 = 3;
/// `txn.liveness_timeout`: the record of a crashed victim expires quickly.
const LIVENESS: Duration = Duration::from_millis(200);
/// `txn.heartbeat_interval`: below `LIVENESS`, so a waiter's record never expires (PD-563).
const HEARTBEAT: Duration = Duration::from_millis(40);
/// AC-TXN-007: a cycle is detected and its victim aborted within this.
pub const MAX_DETECTION: Duration = Duration::from_secs(1);
/// How long the last member of a chain round holds its intent before committing.
const CHAIN_HOLD: Duration = Duration::from_millis(20);
/// Chance, per mille, that a round is a chain (negative control).
const CHAIN_PER_MILLE: u64 = 200;
/// Chances, per mille and per round with faults, of probe loss, a lease move, a crash.
const LOSS_PER_MILLE: u64 = 300;
const LEASE_MOVE_PER_MILLE: u64 = 200;
const CRASH_PER_MILLE: u64 = 150;
/// Bound on the waits of the lease-move fault.
const FAULT_WAIT: Duration = Duration::from_secs(2);

/// Parameters of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadlockConfig {
    /// Seed of every random choice of the run.
    pub seed: u64,
    /// Isolation level of every transaction.
    pub isolation: Isolation,
    /// Probe loss, lease moves, victim coordinator crashes.
    pub faults: bool,
    /// Rounds (one cycle or chain each).
    pub rounds: usize,
}

impl DeadlockConfig {
    /// The default run of `seed`.
    #[must_use]
    pub fn new(seed: u64, isolation: Isolation, faults: bool) -> Self {
        Self {
            seed,
            isolation,
            faults,
            rounds: 8,
        }
    }

    /// `deadlock` or `deadlock-faults`.
    #[must_use]
    pub fn workload_name(&self) -> &'static str {
        if self.faults {
            "deadlock-faults"
        } else {
            "deadlock"
        }
    }

    /// The command that reruns this configuration.
    #[must_use]
    pub fn reproduce(&self) -> String {
        format!(
            "cargo run -p rustegon-sim -- --workload {} --isolation {} --seed {:#x} --txns {}",
            self.workload_name(),
            isolation_name(self.isolation),
            self.seed,
            self.rounds
        )
    }
}

/// What the runs observed.
#[derive(Debug, Clone, Default)]
pub struct DeadlockStats {
    /// Cycle rounds (each with exactly one victim).
    pub cycles: u64,
    /// Chain rounds (no victim).
    pub chains: u64,
    /// Member transactions committed, failed (definite abort), indeterminate.
    pub committed: u64,
    /// See `committed`.
    pub failed: u64,
    /// See `committed`.
    pub info: u64,
    /// Rounds with probe loss, a lease move, a victim coordinator crash.
    pub probe_loss: u64,
    /// See `probe_loss`.
    pub lease_moves: u64,
    /// See `probe_loss`.
    pub crashes: u64,
    /// Detection time of every cycle.
    pub detections: Vec<Duration>,
}

impl DeadlockStats {
    /// Adds the counts of `other`.
    pub fn add(&mut self, other: &Self) {
        self.cycles += other.cycles;
        self.chains += other.chains;
        self.committed += other.committed;
        self.failed += other.failed;
        self.info += other.info;
        self.probe_loss += other.probe_loss;
        self.lease_moves += other.lease_moves;
        self.crashes += other.crashes;
        self.detections.extend_from_slice(&other.detections);
    }

    /// `p50 / p99 / max` of the detection times.
    #[must_use]
    pub fn detection_summary(&self) -> String {
        let mut t = self.detections.clone();
        if t.is_empty() {
            return "no cycle".into();
        }
        t.sort_unstable();
        let at = |q: usize| t[(t.len() * q / 100).min(t.len() - 1)];
        format!(
            "detection over {} cycles: p50 {:?} p99 {:?} max {:?}",
            t.len(),
            at(50),
            at(99),
            t[t.len() - 1]
        )
    }
}

/// A failed run.
#[derive(Debug, Clone)]
pub struct DeadlockFailure {
    /// The seed.
    pub seed: u64,
    /// What went wrong.
    pub what: String,
    /// The command that reruns it.
    pub reproduce: String,
}

impl fmt::Display for DeadlockFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "seed {:#x}: {}\n  reproduce: {}",
            self.seed, self.what, self.reproduce
        )
    }
}

impl std::error::Error for DeadlockFailure {}

/// Runs the workload of `config` and checks it (module docs).
///
/// # Errors
/// The first violated check, or a setup failure.
pub fn run_deadlock(config: &DeadlockConfig) -> Result<DeadlockStats, DeadlockFailure> {
    let fail = |what: String| DeadlockFailure {
        seed: config.seed,
        what,
        reproduce: config.reproduce(),
    };
    let mut driver = Driver::new(config).map_err(fail)?;
    for round in 0..config.rounds {
        driver
            .round()
            .map_err(|e| fail(format!("round {round}: {e}")))?;
    }
    driver.finish().map_err(fail)?;
    Ok(driver.stats)
}

/// Loses probe hops on the thread it is installed on (module docs, "Faults").
struct LoseProbes {
    /// Lose every hop while set.
    all: Arc<AtomicBool>,
    /// Lose about half the hops.
    half: bool,
    rng: SimRng,
}

impl FaultHook for LoseProbes {
    fn hit(&self, point: &'static str, _node: u64) -> FaultAction {
        let lose = point == PROBE_LOST_POINT
            && (self.all.load(Ordering::Relaxed) || (self.half && self.rng.chance(500)));
        if lose {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

/// Crashes the victim's coordinator in its cleanup (module docs, "Faults").
struct CrashCleanup(u64);

impl FaultHook for CrashCleanup {
    fn hit(&self, point: &'static str, node: u64) -> FaultAction {
        if point == "txn.rollback.before_range" && node == self.0 {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

/// One member of a round, before its blocking phase.
struct Member {
    txn: TxnHandle,
    ops: Vec<Op>,
    start: u64,
    /// Elle key and store key of the next member's key; `None`: the chain's last member.
    next: Option<(u64, Vec<u8>)>,
    value: Value,
}

/// What a member's thread returns.
struct Done {
    ops: Vec<Op>,
    result: Result<(), TxnError>,
    start: u64,
    end: u64,
    /// Monotonic time of the blocking call and of its end.
    started: Duration,
    ended: Duration,
}

/// A member thread's shared state and faults.
struct MemberFaults {
    barrier: Arc<Barrier>,
    /// Lose every probe hop while set (lease move).
    all: Arc<AtomicBool>,
    clock: Arc<SystemClock>,
    ticks: Arc<AtomicU64>,
    half_lost: bool,
    seed: u64,
    /// Crash this node in the member's cleanup (it is the victim).
    crash_node: Option<u64>,
}

/// Phase 2 of a member, on its own thread: the blocking append (or the chain's hold) and the
/// commit, all members starting together.
fn run_member(m: Member, f: MemberFaults) -> Done {
    // Fault hooks are per thread.
    let _loss = fault::install(Rc::new(LoseProbes {
        all: f.all,
        half: f.half_lost,
        rng: SimRng::new(f.seed),
    }));
    let _crash = f
        .crash_node
        .map(|node| fault::install(Rc::new(CrashCleanup(node))));
    let Member {
        mut txn,
        mut ops,
        start,
        next,
        value,
    } = m;
    f.barrier.wait();
    let started = f.clock.monotonic();
    let result = if let Some((k, key)) = &next {
        read_append(&mut txn, &mut ops, *k, key, value)
    } else {
        let until = f.clock.monotonic() + CHAIN_HOLD;
        while f.clock.monotonic() < until {
            thread::yield_now();
        }
        Ok(())
    }
    .and_then(|()| txn.commit().map(|_| ()));
    let ended = f.clock.monotonic();
    if f.crash_node.is_some() && result.is_err() {
        // A dead node cleans nothing: the handle's drop would roll back.
        std::mem::forget(txn);
    } else {
        drop(txn);
    }
    Done {
        ops,
        result,
        start,
        end: f.ticks.fetch_add(1, Ordering::SeqCst),
        started,
        ended,
    }
}

struct Driver {
    config: DeadlockConfig,
    router: Arc<StaticRouter>,
    hlc: Arc<Hlc>,
    clock: Arc<SystemClock>,
    coordinators: Vec<TxnCoordinator>,
    /// Coordinators replaced after a crash (fresh RNG seeds).
    replaced: u64,
    rng: SimRng,
    faults: SimRng,
    /// Logical clock of the history (begin and acknowledgement order).
    ticks: Arc<AtomicU64>,
    next_value: Value,
    history: Vec<Txn>,
    stats: DeadlockStats,
}

/// The store key of Elle key `k` (range `k / KEYS`).
fn store_key(k: u64) -> Vec<u8> {
    let range = u8::try_from(k / KEYS).unwrap_or(u8::MAX);
    let n = u8::try_from(k % KEYS).unwrap_or(u8::MAX);
    vec![0x03, b'd', range * 50 + 1, n]
}

fn decode_list(bytes: Option<&[u8]>) -> Result<Vec<Value>, TxnError> {
    let bytes = bytes.unwrap_or_default();
    if !bytes.len().is_multiple_of(8) {
        return Err(TxnError::Internal(format!(
            "a list of {} bytes",
            bytes.len()
        )));
    }
    Ok(bytes
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_be_bytes(*c))
        .collect())
}

fn encode_list(list: &[Value]) -> Vec<u8> {
    list.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// Appends `value` to `key`'s list in one read-modify-write (`Txn::update`: under READ
/// COMMITTED a get-then-put would allow lost updates), recording the list read and the append.
fn read_append(
    txn: &mut TxnHandle,
    ops: &mut Vec<Op>,
    k: u64,
    key: &[u8],
    value: Value,
) -> Result<(), TxnError> {
    // Recorded before the write: an attempt failing after it may have left an intent.
    ops.push(Op::append(k, value));
    let mut malformed = None;
    let read = txn.update(key, |old| match decode_list(old.map(|b| &b[..])) {
        Ok(mut list) => {
            list.push(value);
            Some(VersionValue::Value(encode_list(&list).into()))
        }
        Err(e) => {
            malformed = Some(e);
            None
        }
    })?;
    if let Some(e) = malformed {
        return Err(e);
    }
    let list = decode_list(read.as_deref())?;
    // The read precedes the append within the transaction.
    ops.insert(ops.len() - 1, Op::read_list(k, &list));
    Ok(())
}

/// Whether `e` means the transaction definitely did not commit.
fn definite_abort(e: &TxnError) -> bool {
    matches!(
        e,
        TxnError::Conflict(_)
            | TxnError::Aborted { .. }
            | TxnError::Deadlock
            | TxnError::Timeout { .. }
            | TxnError::WriteTooOld { .. }
    )
}

impl Driver {
    fn new(config: &DeadlockConfig) -> Result<Self, String> {
        let fs = Arc::new(SimFileSystem::new());
        let engine = open_engine(&fs).map_err(|e| format!("engine: {e}"))?;
        let clock = Arc::new(SystemClock::new());
        let hlc = Arc::new(Hlc::new(clock.clone()));
        let mut ranges = Vec::new();
        for r in 0..RANGES {
            let replica: Arc<dyn Replica> = Arc::new(
                LocalReplica::open(LocalReplicaConfig {
                    fs: fs.clone(),
                    log_dir: PathBuf::from(format!("/store/raft-log-{r}")),
                    log_options: LogStoreOptions::default(),
                    engine: Arc::clone(&engine),
                    gc: None,
                    range_id: 3 + r,
                    sideload: None,
                })
                .map_err(|e| format!("replica {r}: {e}"))?,
            );
            let start = if r == 0 {
                Vec::new()
            } else {
                store_key(r * KEYS)[..3].to_vec()
            };
            let eval = RangeEvaluator::new(
                replica,
                Arc::clone(&hlc),
                TxnConfig::default().ts_cache_capacity,
            );
            ranges.push((start, Arc::new(eval)));
        }
        let router = Arc::new(StaticRouter::new(ranges).map_err(|e| format!("router: {e}"))?);
        let mut driver = Self {
            config: config.clone(),
            router,
            hlc,
            clock,
            coordinators: Vec::new(),
            replaced: 0,
            rng: SimRng::new(config.seed),
            faults: SimRng::new(mix(config.seed ^ 0xDEAD_10CC)),
            ticks: Arc::new(AtomicU64::new(0)),
            next_value: 0,
            history: Vec::new(),
            stats: DeadlockStats::default(),
        };
        for slot in 0..COORDINATORS {
            let co = driver.coordinator(slot);
            driver.coordinators.push(co);
        }
        Ok(driver)
    }

    /// A fresh coordinator for `slot` (node `slot + 1`).
    fn coordinator(&mut self, slot: u64) -> TxnCoordinator {
        self.replaced += 1;
        let config = TxnConfig {
            liveness_timeout: LIVENESS,
            heartbeat_interval: HEARTBEAT,
            fault_node: slot + 1,
            ..TxnConfig::default()
        };
        let router: Arc<dyn RangeRouter> = self.router.clone();
        TxnCoordinator::with_router(
            router,
            Arc::clone(&self.hlc),
            self.clock.clone(),
            Arc::new(SimRng::new(mix(self.config.seed ^ (self.replaced << 32)))),
            config,
        )
    }

    fn tick(&self) -> u64 {
        self.ticks.fetch_add(1, Ordering::SeqCst)
    }

    fn value(&mut self) -> Value {
        self.next_value += 1;
        self.next_value
    }

    fn record(&mut self, ops: Vec<Op>, outcome: Outcome, start: u64, end: u64) {
        let (end, counter) = match outcome {
            Outcome::Ok => (Some(end), &mut self.stats.committed),
            Outcome::Fail => (Some(end), &mut self.stats.failed),
            Outcome::Info => (None, &mut self.stats.info),
        };
        *counter += 1;
        let mut ops = ops;
        if outcome == Outcome::Info {
            ops.retain(|op| matches!(op, Op::Append { .. }));
        }
        let id = self.history.len() as u64;
        self.history
            .push(Txn::new(id, outcome, ops).with_time(start, end));
    }

    fn edges(&self) -> usize {
        self.router
            .ranges()
            .iter()
            .filter_map(|r| r.local().map(|l| l.wait_states().len()))
            .sum()
    }

    /// Spins until `cond` or [`FAULT_WAIT`] (`thread::sleep` is disallowed, ADR-029).
    fn spin_until(&self, cond: impl Fn() -> bool) {
        let until = self.clock.monotonic() + FAULT_WAIT;
        while !cond() && self.clock.monotonic() < until {
            thread::yield_now();
        }
    }

    /// Phase 1, one member after the other: begin, then append to the own key. `None` (every
    /// member recorded as failed) when one of them could not: a leftover intent, e.g. of a
    /// crashed victim whose record has not expired yet, is in the way.
    fn begin_members(
        &mut self,
        keys: &[u64],
        coords: &[usize],
        chain: bool,
    ) -> Result<Option<Vec<Member>>, String> {
        let mut members = Vec::new();
        let mut failed = false;
        for (i, &k) in keys.iter().enumerate() {
            let start = self.tick();
            let mut txn = self.coordinators[coords[i]]
                .begin(TxnOptions::with_isolation(self.config.isolation));
            let mut ops = Vec::new();
            let v = self.value();
            let r = read_append(&mut txn, &mut ops, k, &store_key(k), v);
            let next = (!chain || i + 1 < keys.len()).then(|| {
                let nk = keys[(i + 1) % keys.len()];
                (nk, store_key(nk))
            });
            let value = self.value();
            match r {
                Ok(()) => members.push(Member {
                    txn,
                    ops,
                    start,
                    next,
                    value,
                }),
                Err(e) if definite_abort(&e) => {
                    drop(txn);
                    let end = self.tick();
                    self.record(ops, Outcome::Fail, start, end);
                    failed = true;
                }
                Err(e) => return Err(format!("member {i} first write: {e}")),
            }
        }
        if !failed {
            return Ok(Some(members));
        }
        for m in members {
            let Member {
                txn, ops, start, ..
            } = m;
            drop(txn);
            let end = self.tick();
            self.record(ops, Outcome::Fail, start, end);
        }
        Ok(None)
    }

    fn round(&mut self) -> Result<(), String> {
        let chain = self.rng.chance(CHAIN_PER_MILLE);
        let len = if chain { 3 } else { 2 + self.rng.below(2) };
        let first_range = self.rng.below(RANGES);
        let keys: Vec<u64> = (0..len)
            .map(|i| ((first_range + i) % RANGES) * KEYS + self.rng.below(KEYS))
            .collect();
        let coords: Vec<usize> = (0..len)
            .map(|_| self.rng.index(self.coordinators.len()))
            .collect();
        let faults = self.config.faults && !chain;
        let loss = faults && self.faults.chance(LOSS_PER_MILLE);
        let lease_move = faults && self.faults.chance(LEASE_MOVE_PER_MILLE);
        let crash = faults && !lease_move && self.faults.chance(CRASH_PER_MILLE);
        let victim = keys.len() - 1;

        let Some(members) = self.begin_members(&keys, &coords, chain)? else {
            return Ok(());
        };

        // Phase 2, all at once: the blocking writes and the commits.
        let all_lost = Arc::new(AtomicBool::new(lease_move));
        let barrier = Arc::new(Barrier::new(members.len()));
        let crash_node = u64::try_from(coords[victim]).unwrap_or(0) + 1;
        let handles: Vec<_> = members
            .into_iter()
            .enumerate()
            .map(|(i, m)| {
                let (barrier, all, clock, ticks) = (
                    Arc::clone(&barrier),
                    Arc::clone(&all_lost),
                    self.clock.clone(),
                    Arc::clone(&self.ticks),
                );
                let seed = mix(self.config.seed ^ (u64::try_from(i).unwrap_or(0) << 48));
                let faults = MemberFaults {
                    barrier,
                    all,
                    clock,
                    ticks,
                    half_lost: loss,
                    seed,
                    crash_node: (crash && i == victim).then_some(crash_node),
                };
                thread::spawn(move || run_member(m, faults))
            })
            .collect();
        if lease_move {
            // Every member waiting, its edge published: the ranges forget (a lease move), the
            // waiters publish again, then the probes go through.
            let n = handles.len();
            self.spin_until(|| self.edges() >= n);
            for r in self.router.ranges() {
                if let Some(local) = r.local() {
                    local.wait_states().forget_all();
                }
            }
            self.spin_until(|| self.edges() >= n);
            all_lost.store(false, Ordering::Relaxed);
        }
        let mut done = Vec::new();
        for h in handles {
            done.push(h.join().map_err(|_| "a member panicked".to_string())?);
        }
        self.stats.probe_loss += u64::from(loss);
        self.stats.lease_moves += u64::from(lease_move);
        self.check_round(chain, crash, victim, &done)?;
        if crash {
            self.stats.crashes += 1;
            let slot = coords[victim];
            self.coordinators[slot] = self.coordinator(u64::try_from(slot).unwrap_or(0));
        }
        for (i, d) in done.into_iter().enumerate() {
            let outcome = match &d.result {
                Ok(()) => Outcome::Ok,
                _ if crash && i == victim => Outcome::Info,
                Err(e) if definite_abort(e) => Outcome::Fail,
                Err(_) => Outcome::Info,
            };
            self.record(d.ops, outcome, d.start, d.end);
        }
        Ok(())
    }

    /// The per-round checks (module docs).
    fn check_round(
        &mut self,
        chain: bool,
        crash: bool,
        victim: usize,
        done: &[Done],
    ) -> Result<(), String> {
        let deadlocked: Vec<usize> = (0..done.len())
            .filter(|i| matches!(done[*i].result, Err(TxnError::Deadlock)))
            .collect();
        for (i, d) in done.iter().enumerate() {
            if let Err(e) = &d.result
                && !definite_abort(e)
                && !(crash && i == victim)
            {
                return Err(format!("member {i}: unexpected error {e}"));
            }
        }
        if chain {
            self.stats.chains += 1;
            return if deadlocked.is_empty() {
                Ok(())
            } else {
                Err(format!("false deadlock in a chain: members {deadlocked:?}"))
            };
        }
        self.stats.cycles += 1;
        if deadlocked != [victim] {
            let results: Vec<String> = done
                .iter()
                .map(|d| match &d.result {
                    Ok(()) => "ok".into(),
                    Err(e) => e.to_string(),
                })
                .collect();
            return Err(format!(
                "cycle of {} (crash {crash}): deadlock errors at {deadlocked:?}, expected exactly                  [{victim}]; results {results:?}",
                done.len()
            ));
        }
        let last_start = done.iter().map(|d| d.started).max().unwrap_or_default();
        let detection = done[victim].ended.saturating_sub(last_start);
        if detection > MAX_DETECTION {
            return Err(format!("cycle detected after {detection:?}"));
        }
        self.stats.detections.push(detection);
        Ok(())
    }

    /// The final read of every key, then the history checks (module docs).
    fn finish(&mut self) -> Result<(), String> {
        let start = self.tick();
        let mut txn =
            self.coordinators[0].begin(TxnOptions::with_isolation(Isolation::Serializable));
        let mut ops = Vec::new();
        let mut finals = BTreeMap::new();
        for k in 0..RANGES * KEYS {
            let list = txn
                .get(&store_key(k))
                .and_then(|b| decode_list(b.as_deref()))
                .map_err(|e| format!("final read: {e}"))?;
            ops.push(Op::read_list(k, &list));
            finals.insert(k, list);
        }
        txn.commit().map_err(|e| format!("final read: {e}"))?;
        let end = self.tick();
        let id = self.history.len() as u64;
        self.history
            .push(Txn::new(id, Outcome::Ok, ops).with_time(start, Some(end)));
        let history = History::new(self.history.clone());
        for &model in models(self.config.isolation) {
            let report = checker::check(&history, &CheckOptions::new(model))
                .map_err(|e| format!("malformed history: {e}"))?;
            if !report.is_valid() {
                return Err(format!("{model:?} violated: {:?}", report.forbidden));
            }
        }
        // No lost or phantom write.
        for txn in &self.history {
            for op in &txn.ops {
                if let Op::Append { key, value } = op {
                    let present = finals
                        .get(key)
                        .is_some_and(|l: &Vec<Value>| l.contains(value));
                    match txn.outcome {
                        Outcome::Ok if !present => {
                            return Err(format!("lost append {value} to key {key}"));
                        }
                        Outcome::Fail if present => {
                            return Err(format!("failed append {value} to key {key} visible"));
                        }
                        _ => {}
                    }
                }
            }
        }
        let unique: BTreeSet<&Value> = finals.values().flatten().collect();
        if unique.len() != finals.values().map(Vec::len).sum::<usize>() {
            return Err("an element appears twice".into());
        }
        Ok(())
    }
}
