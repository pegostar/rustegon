// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Distributed deadlock detection (TC-TXN-006, AC-TXN-007; transaction-management.md §5.2,
//! §13.4; PD-448 (a), PD-560…PD-563): wait-for cycles whose members are coordinated by
//! different coordinators and wait on intents in different ranges.
//!
//! Fixture: three `LocalReplica`s (ranges 3, 4, 5) over one engine, one evaluator each, routed
//! by **one** `StaticRouter` shared by up to three coordinators (one HLC, own registries, own
//! RNG seeds): a coordinator does not see the others' live transactions, so only the probes of
//! `rustegon_txn::deadlock` can find a cycle spanning them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::{
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use common::{TestRng, as_int, engine_options, int};
use rustegon_cluster::{LocalReplica, LocalReplicaConfig};
use rustegon_mvcc::{Hlc, Replica};
use rustegon_raft::LogStoreOptions;
use rustegon_sim::SimFileSystem;
use rustegon_sim_api::{Clock, FaultAction, FaultHook, SystemClock, fault};
use rustegon_storage::LsmEngine;
use rustegon_txn::{
    PROBE_LOST_POINT, Priority, RangeEvaluator, RangeRouter, StaticRouter, TxnConfig,
    TxnCoordinator, TxnError, TxnOptions,
};

const RANGES: u8 = 3;

/// Three ranges over one engine and `coordinators` coordinators sharing their router.
struct Cluster {
    router: Arc<StaticRouter>,
    coordinators: Vec<TxnCoordinator>,
    clock: Arc<SystemClock>,
}

fn cluster(coordinators: u64, config: &TxnConfig) -> Cluster {
    let fs = Arc::new(SimFileSystem::new());
    let engine = Arc::new(
        LsmEngine::open(fs.clone(), Path::new(common::LSM_DIR), engine_options()).unwrap(),
    );
    let clock = Arc::new(SystemClock::new());
    let hlc = Arc::new(Hlc::new(clock.clone()));
    let ranges = (0..RANGES)
        .map(|r| {
            let replica: Arc<dyn Replica> = Arc::new(
                LocalReplica::open(LocalReplicaConfig {
                    fs: fs.clone(),
                    log_dir: PathBuf::from(format!("/store/raft-log-{r}")),
                    log_options: LogStoreOptions::default(),
                    engine: Arc::clone(&engine),
                    gc: None,
                    range_id: 3 + u64::from(r),
                    sideload: None,
                })
                .unwrap(),
            );
            let start = if r == 0 {
                Vec::new()
            } else {
                vec![0x03, b'k', r * 50]
            };
            let eval = RangeEvaluator::new(replica, Arc::clone(&hlc), config.ts_cache_capacity);
            (start, Arc::new(eval))
        })
        .collect();
    let router = Arc::new(StaticRouter::new(ranges).unwrap());
    let coordinators = (0..coordinators)
        .map(|i| {
            let config = TxnConfig {
                fault_node: i + 1,
                ..config.clone()
            };
            TxnCoordinator::with_router(
                router.clone(),
                Arc::clone(&hlc),
                clock.clone(),
                TestRng::new(1000 + i),
                config,
            )
        })
        .collect();
    Cluster {
        router,
        coordinators,
        clock,
    }
}

/// Key of member `member` of run `run`, in range `range`.
fn dk(range: u8, run: u16, member: u8) -> Vec<u8> {
    let [hi, lo] = run.to_be_bytes();
    vec![0x03, b'k', range * 50 + 1, hi, lo, member]
}

/// Loses every probe hop while set (a per-thread hook: install it on each waiter's thread).
struct LoseProbes {
    lossy: Arc<AtomicBool>,
    /// Lose one hop in `every` (with `lossy` unset); 0: none.
    every: u64,
    hits: AtomicU64,
}

impl FaultHook for LoseProbes {
    fn hit(&self, point: &'static str, _node: u64) -> FaultAction {
        if point != PROBE_LOST_POINT {
            return FaultAction::Continue;
        }
        // SplitMix64 of the hit count: a seeded, irregular loss pattern (a regular one could
        // always hit the same hop of every probe).
        let mut z = self
            .hits
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let lose = self.lossy.load(Ordering::Relaxed)
            || (self.every != 0 && !z.is_multiple_of(self.every));
        if lose {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

/// How a cycle run is set up.
#[derive(Clone)]
struct Plan {
    /// Coordinator of each member (the member count is the cycle length).
    coordinator_of: Vec<usize>,
    priorities: Vec<Priority>,
    /// Lose all but one hop in `lose_every` (0: no loss).
    lose_every: u64,
    /// Lose every hop while set.
    lossy: Arc<AtomicBool>,
    run: u16,
}

impl Plan {
    fn new(coordinator_of: Vec<usize>, run: u16) -> Self {
        let n = coordinator_of.len();
        Self {
            coordinator_of,
            priorities: vec![Priority::Normal; n],
            lose_every: 0,
            lossy: Arc::new(AtomicBool::new(false)),
            run,
        }
    }
}

/// What a cycle run observed.
struct Outcome {
    /// Per member: `Ok` (committed) or the error of its blocking write or commit.
    results: Vec<Result<(), TxnError>>,
    /// Member ids and priorities.
    ids: Vec<([u8; 16], u32)>,
    /// From the start of the last member's blocking write to the victim's error.
    detection: Option<Duration>,
}

impl Outcome {
    fn deadlocked(&self) -> Vec<usize> {
        (0..self.results.len())
            .filter(|i| matches!(self.results[*i], Err(TxnError::Deadlock)))
            .collect()
    }

    /// The member the §5.2 rule picks: lowest priority, then the youngest. Members begin in
    /// index order on one HLC, so the youngest has the largest index.
    fn expected_victim(&self) -> usize {
        (0..self.ids.len())
            .min_by_key(|i| (self.ids[*i].1, std::cmp::Reverse(*i)))
            .unwrap()
    }
}

/// Member `i` writes its own key in range `i % RANGES`, then (all at once) the next member's:
/// a wait-for cycle over all members, across ranges and coordinators.
fn run_cycle(c: &Cluster, plan: &Plan) -> Outcome {
    let n = plan.coordinator_of.len();
    let keys: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            dk(
                u8::try_from(i).unwrap() % RANGES,
                plan.run,
                u8::try_from(i).unwrap(),
            )
        })
        .collect();
    let txns: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            let co = &c.coordinators[plan.coordinator_of[i]];
            let mut t = co.begin(TxnOptions {
                priority: plan.priorities[i],
                ..TxnOptions::default()
            });
            t.put(key, int(i64::try_from(i).unwrap())).unwrap();
            t
        })
        .collect();
    let ids = txns.iter().map(|t| (t.id(), t.priority())).collect();
    let barrier = Arc::new(Barrier::new(n));
    let handles: Vec<_> = txns
        .into_iter()
        .enumerate()
        .map(|(i, mut t)| {
            let next = keys[(i + 1) % n].clone();
            let barrier = Arc::clone(&barrier);
            let clock = c.clock.clone();
            let (lossy, every) = (Arc::clone(&plan.lossy), plan.lose_every);
            thread::spawn(move || {
                // Fault hooks are per thread: each waiter loses its own probes.
                let _guard = fault::install(Rc::new(LoseProbes {
                    lossy,
                    every,
                    hits: AtomicU64::new(0),
                }));
                barrier.wait();
                let started = clock.monotonic();
                let r = t
                    .put(&next, int(i64::try_from(i).unwrap()))
                    .and_then(|()| t.commit().map(|_| ()));
                (r, started, clock.monotonic())
            })
        })
        .collect();
    let joined: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let last_start = joined.iter().map(|(_, s, _)| *s).max().unwrap();
    let mut detection = None;
    let mut results = Vec::new();
    for (r, _, ended) in joined {
        if matches!(r, Err(TxnError::Deadlock)) {
            detection = Some(ended.saturating_sub(last_start));
        }
        results.push(r);
    }
    Outcome {
        results,
        ids,
        detection,
    }
}

/// Exactly one victim, the others committed, the data says so, detection within 1 s.
fn check_one_victim(c: &Cluster, plan: &Plan, o: &Outcome) -> usize {
    let members = o.results.len();
    let victims = o.deadlocked();
    assert_eq!(victims.len(), 1, "exactly one victim: {:?}", o.results);
    let victim = victims[0];
    for (i, r) in o.results.iter().enumerate() {
        if i != victim {
            assert!(r.is_ok(), "member {i} must commit: {r:?}");
        }
    }
    let e = o.results[victim].as_ref().unwrap_err();
    assert!(e.is_retryable());
    assert_eq!(e.code().code(), 2005, "{e}");
    let co = &c.coordinators[0];
    for i in 0..members {
        // Key of member `i + 1` holds `i`'s write unless `i` was the victim.
        let key = dk(
            u8::try_from((i + 1) % members).unwrap() % RANGES,
            plan.run,
            u8::try_from((i + 1) % members).unwrap(),
        );
        let expected = if i == victim { (i + 1) % members } else { i };
        assert_eq!(
            as_int(co.get_latest(&key).unwrap().as_ref()),
            i64::try_from(expected).unwrap(),
            "member {i}"
        );
    }
    let latency = o.detection.unwrap();
    assert!(
        latency < Duration::from_secs(1),
        "detected after {latency:?}"
    );
    for co in &c.coordinators {
        assert_eq!(co.live_transactions(), 0);
    }
    for r in c.router.ranges() {
        assert!(
            r.local().unwrap().wait_states().is_empty(),
            "no edge outlives its wait"
        );
    }
    victim
}

#[test]
fn tc_txn_006_two_cycle_across_ranges_and_coordinators() {
    let c = cluster(2, &TxnConfig::default());
    let plan = Plan::new(vec![0, 1], 1);
    let o = run_cycle(&c, &plan);
    let v = check_one_victim(&c, &plan, &o);
    assert_eq!(v, o.expected_victim());
}

#[test]
fn tc_txn_006_three_cycle_across_ranges_and_coordinators() {
    let c = cluster(3, &TxnConfig::default());
    let plan = Plan::new(vec![0, 1, 2], 1);
    let o = run_cycle(&c, &plan);
    let v = check_one_victim(&c, &plan, &o);
    assert_eq!(v, o.expected_victim());
}

#[test]
fn tc_txn_006_three_cycle_two_of_three_members_on_one_coordinator() {
    // Members 0 and 2 share a coordinator, 1 is elsewhere: no registry sees the whole cycle.
    let c = cluster(2, &TxnConfig::default());
    let plan = Plan::new(vec![0, 1, 0], 1);
    let o = run_cycle(&c, &plan);
    let v = check_one_victim(&c, &plan, &o);
    assert_eq!(v, o.expected_victim());
}

#[test]
fn tc_txn_006_victim_is_the_lowest_priority_class() {
    let c = cluster(3, &TxnConfig::default());
    for (run, low) in [(1, 0), (2, 1), (3, 2)] {
        let mut plan = Plan::new(vec![0, 1, 2], run);
        plan.priorities[low] = Priority::Low;
        let o = run_cycle(&c, &plan);
        assert_eq!(check_one_victim(&c, &plan, &o), low);
    }
}

#[test]
fn tc_txn_006_chain_that_is_not_a_cycle_aborts_nobody() {
    // 0 waits for 1, 1 waits for 2 across three coordinators and ranges; 2 is not waiting and
    // commits after several probe TTLs.
    let c = cluster(3, &TxnConfig::default());
    let keys: Vec<Vec<u8>> = (0..3).map(|i| dk(i, 7, i)).collect();
    let mut txns: Vec<_> = (0..3)
        .map(|i| {
            let mut t = c.coordinators[i].begin(TxnOptions::default());
            t.put(&keys[i], int(0)).unwrap();
            t
        })
        .collect();
    let mut t2 = txns.pop().unwrap();
    let handles: Vec<_> = txns
        .into_iter()
        .enumerate()
        .map(|(i, mut t)| {
            let next = keys[i + 1].clone();
            thread::spawn(move || {
                t.put(&next, int(i64::try_from(i).unwrap() + 1))
                    .and_then(|()| t.commit().map(|_| ()))
            })
        })
        .collect();
    // Both waits are published (one edge per waiter in its anchor's range).
    let edges = || {
        c.router
            .ranges()
            .iter()
            .map(|r| r.local().unwrap().wait_states().len())
            .sum::<usize>()
    };
    while edges() < 2 {
        thread::yield_now();
    }
    // Several probe TTLs (`thread::sleep` is disallowed, ADR-029: spin on the clock).
    let until = c.clock.monotonic() + Duration::from_millis(600);
    while c.clock.monotonic() < until {
        thread::yield_now();
    }
    t2.commit().unwrap();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let co = &c.coordinators[0];
    assert_eq!(as_int(co.get_latest(&keys[1]).unwrap().as_ref()), 1);
    assert_eq!(as_int(co.get_latest(&keys[2]).unwrap().as_ref()), 2);
}

#[test]
fn tc_txn_006_probe_loss_delays_but_does_not_prevent_detection() {
    // Half the hops of a 3-cycle's probes lost, two thirds of a 2-cycle's: a probe needs every
    // hop and the doom mark through, so it succeeds once in 8 or 9 slices per member.
    let c = cluster(3, &TxnConfig::default());
    for (run, members, every) in [(1, vec![0, 1, 2], 2), (2, vec![0, 1], 3)] {
        let mut plan = Plan::new(members, run);
        plan.lose_every = every;
        let o = run_cycle(&c, &plan);
        let v = check_one_victim(&c, &plan, &o);
        assert_eq!(v, o.expected_victim());
    }
}

#[test]
fn tc_txn_006_wait_state_lost_with_a_lease_move_is_published_again() {
    // Every probe hop is lost until the ranges have forgotten their wait states (what a range
    // whose lease or leadership moved starts with) and the waiters have published them again.
    let c = Arc::new(cluster(3, &TxnConfig::default()));
    let plan = Plan::new(vec![0, 1, 2], 1);
    plan.lossy.store(true, Ordering::Relaxed);
    let runner = {
        let (c, plan) = (Arc::clone(&c), plan.clone());
        thread::spawn(move || run_cycle(&c, &plan))
    };
    let edges = || {
        c.router
            .ranges()
            .iter()
            .map(|r| r.local().unwrap().wait_states().len())
            .sum::<usize>()
    };
    while edges() < 3 {
        thread::yield_now();
    }
    for r in c.router.ranges() {
        r.local().unwrap().wait_states().forget_all();
    }
    while edges() < 3 {
        thread::yield_now();
    }
    plan.lossy.store(false, Ordering::Relaxed);
    let o = runner.join().unwrap();
    assert_eq!(o.deadlocked().len(), 1, "{:?}", o.results);
    assert_eq!(o.deadlocked()[0], o.expected_victim());
    assert_eq!(o.results.iter().filter(|r| r.is_ok()).count(), 2);
}

/// Crashes `point` on `node` (this thread only).
struct CrashAt(&'static str, u64);

impl FaultHook for CrashAt {
    fn hit(&self, point: &'static str, node: u64) -> FaultAction {
        if point == self.0 && node == self.1 {
            FaultAction::Crash
        } else {
            FaultAction::Continue
        }
    }
}

#[test]
fn tc_txn_006_victim_coordinator_crashing_in_its_abort_leaves_an_expired_record() {
    // The victim's coordinator dies while cleaning up (no intent removed, record PENDING): the
    // survivor proceeds once the record has expired (§5.1 push), its edge expiring first.
    let config = TxnConfig {
        liveness_timeout: Duration::from_millis(300),
        ..TxnConfig::default()
    };
    let c = cluster(2, &config);
    let (ka, kb) = (dk(0, 9, 0), dk(1, 9, 1));
    let mut a = c.coordinators[0].begin(TxnOptions::default());
    let mut b = c.coordinators[1].begin(TxnOptions {
        priority: Priority::Low,
        ..TxnOptions::default()
    });
    a.put(&ka, int(1)).unwrap();
    b.put(&kb, int(2)).unwrap();
    let (kb2, ka2) = (kb.clone(), ka.clone());
    let ha = thread::spawn(move || a.put(&kb2, int(1)).and_then(|()| a.commit().map(|_| ())));
    let hb = thread::spawn(move || {
        // Coordinator 1 is node 2 (`fault_node`): its first cleanup step crashes.
        let _guard = fault::install(Rc::new(CrashAt("txn.rollback.before_range", 2)));
        let r = b.put(&ka2, int(2));
        // A dead node cleans nothing: the handle is not dropped (its drop would roll back).
        std::mem::forget(b);
        r
    });
    let rb = hb.join().unwrap();
    assert!(matches!(rb, Err(TxnError::Deadlock)), "{rb:?}");
    ha.join().unwrap().unwrap();
    let co = &c.coordinators[0];
    assert_eq!(as_int(co.get_latest(&ka).unwrap().as_ref()), 1);
    assert_eq!(as_int(co.get_latest(&kb).unwrap().as_ref()), 1);
}

#[test]
fn ac_txn_007_two_and_three_cycles_detected_within_1s_p99() {
    // AC-TXN-007: p99 of the detection time over 1000 runs (2- and 3-cycles alternating, every
    // member on its own coordinator and range).
    const RUNS: u16 = 1000;
    let c = cluster(3, &TxnConfig::default());
    let mut times: Vec<Duration> = (1..=RUNS)
        .map(|run| {
            let members = if run % 2 == 0 {
                vec![0, 1]
            } else {
                vec![0, 1, 2]
            };
            let plan = Plan::new(members, run);
            let o = run_cycle(&c, &plan);
            check_one_victim(&c, &plan, &o);
            o.detection.unwrap()
        })
        .collect();
    times.sort_unstable();
    let at = |q: usize| times[(times.len() * q / 100).min(times.len() - 1)];
    eprintln!(
        "AC-TXN-007 detection over {RUNS} runs: min {:?} p50 {:?} p90 {:?} p99 {:?} max {:?}",
        times[0],
        at(50),
        at(90),
        at(99),
        times[times.len() - 1]
    );
    assert!(at(99) < Duration::from_secs(1), "p99 {:?}", at(99));
}
