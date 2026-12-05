// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! WGL linearizability checker: classic histories, unknown outcomes, compound operations, the
//! bound, and a property test against a sequential register (TC-REP-001, PD-352).

use std::collections::HashMap;

use proptest::prelude::*;

use super::{
    DEFAULT_MAX_CONFIGURATIONS, History, LinearizabilityReport, Op, Outcome, Txn,
    check_linearizability,
};

const X: u64 = 1;
const Y: u64 = 2;

fn w(id: u64, value: u64, start: u64, end: u64) -> Txn {
    Txn::new(id, Outcome::Ok, vec![Op::write(X, value)]).with_time(start, Some(end))
}

fn r(id: u64, value: Option<u64>, start: u64, end: u64) -> Txn {
    Txn::new(id, Outcome::Ok, vec![Op::read_register(X, value)]).with_time(start, Some(end))
}

fn info_w(id: u64, value: u64, start: u64) -> Txn {
    Txn::new(id, Outcome::Info, vec![Op::write(X, value)]).with_time(start, None)
}

fn run(txns: Vec<Txn>) -> LinearizabilityReport {
    check_linearizability(&History::new(txns), DEFAULT_MAX_CONFIGURATIONS).unwrap()
}

fn linearizable(txns: Vec<Txn>) -> bool {
    let report = run(txns);
    assert!(report.undecided.is_empty(), "{report:?}");
    report.is_valid()
}

#[test]
fn tc_rep_001_wgl_sequential_history_is_linearizable() {
    assert!(linearizable(vec![
        r(0, None, 0, 1),
        w(1, 10, 2, 3),
        r(2, Some(10), 4, 5),
        w(3, 20, 6, 7),
        r(4, Some(20), 8, 9),
    ]));
    assert!(linearizable(vec![]));
}

#[test]
fn tc_rep_001_wgl_read_concurrent_with_a_write_may_see_either_value() {
    for seen in [None, Some(10)] {
        assert!(linearizable(vec![w(0, 10, 0, 10), r(1, seen, 2, 3)]));
    }
    // An instant shared by a return and an invocation is concurrency, not precedence.
    assert!(linearizable(vec![w(0, 10, 0, 5), r(1, None, 5, 6)]));
}

#[test]
fn tc_rep_001_wgl_stale_read_after_acknowledged_write_is_flagged() {
    let report = run(vec![w(0, 10, 0, 1), r(1, None, 2, 3)]);
    assert_eq!(report.violations.len(), 1, "{report:?}");
    let v = &report.violations[0];
    assert_eq!((v.key, v.linearized, v.value), (X, 1, Some(10)));
    assert_eq!(v.blocked, vec![1]);
}

/// Two reads inside one write's interval must not see the new value and then the old one.
#[test]
fn tc_rep_001_wgl_new_old_inversion_is_flagged() {
    let inversion = vec![w(0, 10, 0, 10), r(1, Some(10), 1, 2), r(2, None, 3, 4)];
    assert!(!linearizable(inversion));
    let in_order = vec![w(0, 10, 0, 10), r(1, None, 1, 2), r(2, Some(10), 3, 4)];
    assert!(linearizable(in_order));
}

#[test]
fn tc_rep_001_wgl_read_of_a_value_never_written_or_aborted_is_flagged() {
    assert!(!linearizable(vec![r(0, Some(7), 0, 1)]));
    let aborted = Txn::new(0, Outcome::Fail, vec![Op::write(X, 7)]).with_time(0, Some(1));
    assert!(!linearizable(vec![aborted, r(1, Some(7), 2, 3)]));
}

#[test]
fn tc_rep_001_wgl_concurrent_writes_take_either_order_but_one_order() {
    let writes = [w(0, 10, 0, 5), w(1, 20, 1, 6)];
    for last in [10, 20] {
        let mut h = writes.to_vec();
        h.push(r(2, Some(last), 7, 8));
        assert!(linearizable(h));
    }
    // Once a read fixed the order, a later read cannot see the other write on top.
    let mut h = writes.to_vec();
    h.extend([r(2, Some(10), 7, 8), r(3, Some(20), 9, 10)]);
    assert!(!linearizable(h));
    // Unless that read ran while the writes were still in flight.
    let mut h = writes.to_vec();
    h.extend([r(2, Some(10), 2, 3), r(3, Some(20), 9, 10)]);
    assert!(linearizable(h));
}

#[test]
fn tc_rep_001_wgl_unknown_outcome_write_may_take_effect_late_or_never() {
    // Never observed: as if it never happened.
    assert!(linearizable(vec![
        w(0, 10, 0, 1),
        info_w(1, 20, 2),
        r(2, Some(10), 3, 4),
        r(3, Some(10), 9, 10),
    ]));
    // Takes effect long after its client gave up.
    assert!(linearizable(vec![
        w(0, 10, 0, 1),
        info_w(1, 20, 2),
        r(2, Some(10), 3, 4),
        r(3, Some(20), 9, 10),
    ]));
    // It takes effect once: the old value does not come back.
    assert!(!linearizable(vec![
        w(0, 10, 0, 1),
        info_w(1, 20, 2),
        r(2, Some(20), 3, 4),
        r(3, Some(10), 9, 10),
    ]));
    // And not before it was invoked.
    assert!(!linearizable(vec![r(0, Some(20), 0, 1), info_w(1, 20, 2)]));
}

/// A commit found committed after the fact: `Ok` without an acknowledgement time. It must take
/// effect, at any time after its start.
#[test]
fn tc_rep_001_wgl_ok_without_acknowledgement_is_required_but_unbounded() {
    let late = Txn::new(1, Outcome::Ok, vec![Op::write(X, 20)]).with_time(2, None);
    assert!(linearizable(vec![
        w(0, 10, 0, 1),
        late.clone(),
        r(2, Some(10), 3, 4),
        r(3, Some(20), 5, 6),
    ]));
    // Its read is a real observation, unlike an `Info` transaction's.
    let rw = |outcome| {
        let ops = vec![Op::read_register(X, None), Op::write(X, 20)];
        vec![
            w(0, 10, 0, 1),
            Txn::new(1, outcome, ops).with_time(2, None),
            r(2, Some(20), 5, 6),
        ]
    };
    assert!(!linearizable(rw(Outcome::Ok)));
    assert!(linearizable(rw(Outcome::Info)));
}

/// A transaction's operations on one register are one atomic operation.
#[test]
fn tc_rep_001_wgl_compound_operations_are_atomic() {
    let rw = |id, seen, value, start, end| {
        let ops = vec![Op::read_register(X, seen), Op::write(X, value)];
        Txn::new(id, Outcome::Ok, ops).with_time(start, Some(end))
    };
    // Lost update: both read nil and wrote.
    assert!(!linearizable(vec![
        rw(0, None, 10, 0, 5),
        rw(1, None, 20, 1, 6)
    ]));
    assert!(linearizable(vec![
        rw(0, None, 10, 0, 5),
        rw(1, Some(10), 20, 1, 6)
    ]));
    // Read-your-writes inside the operation; an intermediate value is never visible outside.
    let own = vec![
        Op::write(X, 10),
        Op::read_register(X, Some(10)),
        Op::write(X, 11),
    ];
    let own = Txn::new(0, Outcome::Ok, own).with_time(0, Some(5));
    assert!(linearizable(vec![own.clone(), r(1, Some(11), 6, 7)]));
    assert!(!linearizable(vec![own, r(1, Some(10), 1, 2)]));
}

/// Registers are checked independently; a multi-register transaction is one operation on each.
#[test]
fn tc_rep_001_wgl_registers_are_partitioned() {
    let both = vec![Op::write(X, 10), Op::write(Y, 10)];
    let stale_y = vec![Op::read_register(X, Some(10)), Op::read_register(Y, None)];
    let report = run(vec![
        Txn::new(0, Outcome::Ok, both).with_time(0, Some(1)),
        Txn::new(1, Outcome::Ok, stale_y).with_time(2, Some(3)),
        // List operations and transactions without an interval do not disturb the check.
        Txn::new(
            2,
            Outcome::Ok,
            vec![Op::append(X, 1), Op::read_list(X, &[1])],
        ),
        Txn::new(3, Outcome::Ok, vec![Op::read_register(X, Some(10))]),
    ]);
    assert_eq!(report.operations, 5);
    assert_eq!(
        report.violations.iter().map(|v| v.key).collect::<Vec<_>>(),
        vec![Y]
    );
}

/// Twelve concurrent writes and a read no order satisfies: the search must visit every subset
/// of the writes. A small bound gives up as undecided; the default one rejects.
#[test]
fn tc_rep_001_wgl_bound_reports_undecided_instead_of_running_forever() {
    let mut txns: Vec<Txn> = (0..12).map(|i| w(i, 100 + i, 0, 50)).collect();
    txns.push(r(99, Some(7), 60, 61));
    let history = History::new(txns);
    let bounded = check_linearizability(&history, 1_000).unwrap();
    assert_eq!(bounded.undecided, vec![X]);
    assert!(bounded.violations.is_empty(), "{bounded:?}");
    assert_eq!(bounded.configurations, 1_001);
    let full = check_linearizability(&history, DEFAULT_MAX_CONFIGURATIONS).unwrap();
    assert!(full.undecided.is_empty(), "{full:?}");
    assert_eq!(full.violations.len(), 1);
    // The memoization at work: one configuration per (subset, last write), 12 * 2^11, instead
    // of the 12! interleavings.
    assert_eq!(full.configurations, 12 << 11);
}

// ---- property test: histories of a sequential register ----------------------------------------

/// A generated operation: what it does, on which register, how it ends, and how far its
/// interval reaches before and after the instant it takes effect.
#[derive(Debug, Clone)]
struct Spec {
    /// 0 read, 1 write, 2 read then write.
    kind: u8,
    key: u64,
    /// 0 `Fail`, 1 `Info` that took effect, 2 `Info` that did not, else `Ok`.
    outcome: u8,
    before: u64,
    after: u64,
}

fn specs() -> impl Strategy<Value = Vec<Spec>> {
    let spec = (0u8..3, 1u64..3, 0u8..12, 0u64..40, 0u64..40).prop_map(
        |(kind, key, outcome, before, after)| Spec {
            kind,
            key,
            outcome,
            before,
            after,
        },
    );
    prop::collection::vec(spec, 1..60)
}

/// Runs the operations one at a time, operation `i` taking effect at instant `10 * i + 50`,
/// and records each with an interval around that instant: intervals overlap up to eight
/// neighbours, the effects stay sequential.
fn sequential_history(specs: &[Spec]) -> History {
    let mut registers: HashMap<u64, u64> = HashMap::new();
    let mut txns = Vec::new();
    for (i, spec) in (0u64..).zip(specs) {
        let outcome = match spec.outcome {
            0 => Outcome::Fail,
            1 | 2 => Outcome::Info,
            _ => Outcome::Ok,
        };
        let takes_effect = !matches!(spec.outcome, 0 | 2);
        let mut ops = Vec::new();
        if spec.kind != 1 {
            ops.push(Op::read_register(
                spec.key,
                registers.get(&spec.key).copied(),
            ));
        }
        if spec.kind != 0 {
            // Unique values: the operation's index.
            ops.push(Op::write(spec.key, i + 1));
            if takes_effect {
                registers.insert(spec.key, i + 1);
            }
        }
        let at = 10 * i + 50;
        let end = (outcome != Outcome::Info).then_some(at + spec.after);
        txns.push(Txn::new(i, outcome, ops).with_time(at - spec.before, end));
    }
    History::new(txns)
}

/// The targeted mutation: some acknowledged read is made to return a value that was
/// overwritten before the read began (`old`'s write was acknowledged before `new`'s was
/// invoked, and `new`'s before the read was), or nil after an acknowledged write. Returns
/// `None` if the history has no such triple.
fn with_stale_read(history: &History) -> Option<History> {
    let ok: Vec<&Txn> = history
        .txns
        .iter()
        .filter(|t| t.outcome == Outcome::Ok)
        .collect();
    let written = |t: &Txn, key: u64| {
        t.ops.iter().rev().find_map(|op| match *op {
            Op::Write { key: k, value } if k == key => Some(value),
            _ => None,
        })
    };
    for (idx, read) in history.txns.iter().enumerate() {
        let [Op::ReadRegister { key, .. }] = &read.ops[..] else {
            continue;
        };
        let key = *key;
        if read.outcome != Outcome::Ok {
            continue;
        }
        let (read_start, _) = interval(read)?;
        for new in &ok {
            let Some((new_start, new_end)) = interval(new).filter(|_| written(new, key).is_some())
            else {
                continue;
            };
            if new_end >= read_start {
                continue;
            }
            // The value overwritten: an earlier acknowledged write, else the initial nil.
            let old = ok.iter().find_map(|old| {
                let (_, old_end) = interval(old)?;
                written(old, key).filter(|_| old_end < new_start)
            });
            let mut mutated = history.clone();
            mutated.txns[idx].ops = vec![Op::read_register(key, old)];
            return Some(mutated);
        }
    }
    None
}

fn interval(t: &Txn) -> Option<(u64, u64)> {
    let time = t.time?;
    Some((time.start, time.end?))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn tc_rep_001_wgl_accepts_sequential_register_histories_and_rejects_a_stale_read(
        specs in specs()
    ) {
        let history = sequential_history(&specs);
        let report = check_linearizability(&history, DEFAULT_MAX_CONFIGURATIONS).unwrap();
        prop_assert!(report.undecided.is_empty(), "{:?}", report);
        prop_assert!(report.is_valid(), "{:?}", report);
        if let Some(mutated) = with_stale_read(&history) {
            let report = check_linearizability(&mutated, DEFAULT_MAX_CONFIGURATIONS).unwrap();
            prop_assert!(report.undecided.is_empty(), "{:?}", report);
            prop_assert!(!report.is_valid(), "stale read accepted: {:?}", mutated);
        }
    }
}

/// The mutation is not vacuous: most generated histories have a read to make stale.
#[test]
fn tc_rep_001_wgl_property_mutation_applies() {
    use proptest::{strategy::ValueTree, test_runner::TestRunner};
    let mut runner = TestRunner::deterministic();
    let mutated = (0..100)
        .filter(|_| {
            let specs = specs().new_tree(&mut runner).unwrap().current();
            with_stale_read(&sequential_history(&specs)).is_some()
        })
        .count();
    assert!(mutated >= 50, "only {mutated} of 100 histories mutated");
}
