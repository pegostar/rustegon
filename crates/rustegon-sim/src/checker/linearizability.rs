// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Linearizability check of register histories (TC-REP-001, TC-CON-001; PD-352 (b)).
//!
//! The Elle-style inference of the parent module adds a dependency only when the observations
//! imply it, so it is sound but not complete on rw-registers: two blind writes of one register
//! stay unordered, and a read returning the older one after both were acknowledged is not
//! flagged. This module is the complete check for the single-register case: it decides
//! whether the operations on each register can be put in one order that respects real time and
//! in which every read returns the value of the latest preceding write.
//!
//! # Algorithm
//! The search of Wing & Gong (*Testing and Verifying Concurrent Objects*, JPDC 1993, §4.2)
//! with the memoization of Lowe (*Testing for Linearizability*, Concurrency and Computation
//! 2017, §4: "WGL"), which is what Porcupine and Knossos implement:
//! - A *configuration* is the set of operations linearized so far plus the register's value.
//! - From a configuration, the next operation in the order can only be a *minimal* one: an
//!   operation not yet linearized that no other pending operation precedes in real time (`p`
//!   precedes `o` iff `p` returned strictly before `o` was invoked; equal instants are
//!   concurrency, as in `realtime`). Each minimal operation the register model accepts in the
//!   current value is tried in turn, depth first; a dead end backtracks.
//! - Two paths reaching the same configuration have the same futures, so a configuration is
//!   explored once (the cache). This is what makes the search practical: its size is bounded by
//!   the reachable configurations, not by the interleavings.
//! - The history is linearizable iff a configuration with every *required* operation
//!   linearized is reached.
//!
//! **P-compositionality** (Herlihy & Wing, *Linearizability*, TOPLAS 1990, Theorem 1,
//! locality; Horn & Kroening, *Faster Linearizability Checking via P-compositionality*, FORTE
//! 2015): a history is linearizable iff its projection on each object is, so every register is
//! searched alone. The search is exponential in the worst case (the problem is NP-complete,
//! Gibbons & Korach 1997), hence the bound on explored configurations: past it the register is
//! reported *undecided*, never accepted or rejected.
//!
//! # Operations
//! One operation per transaction and register: the transaction's reads and writes of that
//! register, in program order, applied atomically (a *compound* operation; a single read or a
//! single write is the classic register operation). Its interval is the transaction's
//! `[start, end]`. By outcome:
//! - [`Outcome::Ok`]: required. Without an `end` (a commit found committed after the fact) it
//!   may take effect at any time after its start.
//! - [`Outcome::Fail`]: left out; it never took effect, so a read of one of its values can
//!   never be linearized and is reported.
//! - [`Outcome::Info`]: optional, at any time after its start or never. Its reads are unknown
//!   (history docs) and dropped; it is kept only if a required operation read its final value.
//!   Dropping the others loses nothing: after such a write the register holds a value no
//!   operation expects, so no linearization needs it.
//!
//! # Soundness of the projection for transactions
//! A transaction touching several registers is projected on each. If the history is strictly
//! serializable there is one order of the committed transactions that respects real time and
//! in which each transaction reads the latest values; restricted to the transactions touching
//! one register, the same order is a linearization of the compound operations above. So a
//! violation found here is a strict-serializability violation (no false positive), for
//! single-register and multi-register transactions alike; the converse does not hold (write
//! skew spans two registers and each projection is fine), which is why the dependency-graph
//! check stays. Weaker models do not imply it (READ COMMITTED permits a lost update, which is
//! a non-linearizable pair of read-then-write operations; plain serializability has no
//! real-time order), so callers run this check only for
//! [`super::ConsistencyModel::StrictSerializable`].
//!
//! List-append operations are ignored.

use std::collections::{BTreeMap, HashSet};

use super::history::{History, HistoryError, Key, Op, Outcome, RegisterRead, TxnId, Value};

/// Default bound on explored configurations per register. A workload history with a handful
/// of concurrent clients needs a few per operation; the cache holds one bit per operation and
/// configuration, so this caps it at some tens of megabytes on a 10^3-operation register.
pub const DEFAULT_MAX_CONFIGURATIONS: usize = 100_000;

/// "Never returned": later than every invocation.
const NEVER: u64 = u64::MAX;

/// Value of a register (`None`: the initial nil).
type State = Option<Value>;

/// A register that is not linearizable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonLinearizable {
    /// The register.
    pub key: Key,
    /// Operations in the longest linearizable prefix the search found.
    pub linearized: usize,
    /// The register's value after that prefix (`None`: nil).
    pub value: Option<Value>,
    /// Transactions whose operation could come next after that prefix; none leads to a
    /// complete linearization (typically: the stale read, and what is concurrent with it).
    pub blocked: Vec<TxnId>,
}

/// Result of [`check_linearizability`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinearizabilityReport {
    /// Registers with no linearization: the history is linearizable only if this is empty.
    pub violations: Vec<NonLinearizable>,
    /// Registers whose search hit the bound: neither accepted nor rejected.
    pub undecided: Vec<Key>,
    /// Register operations checked, over all registers.
    pub operations: usize,
    /// Configurations explored, over all registers.
    pub configurations: usize,
}

impl LinearizabilityReport {
    /// Returns `true` if no register was found non-linearizable (see also `undecided`).
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.violations.is_empty()
    }
}

/// One step of a compound operation.
#[derive(Debug, Clone, Copy)]
enum Step {
    Read(State),
    Write(Value),
}

/// The operations of one transaction on one register.
#[derive(Debug)]
struct RegOp {
    id: TxnId,
    steps: Vec<Step>,
    /// `Ok` (must be linearized) as opposed to `Info` (may be).
    required: bool,
    call: u64,
    ret: u64,
}

/// Checks every register of `history` for linearizability, exploring at most
/// `max_configurations` configurations per register (module docs).
///
/// # Errors
/// [`HistoryError`] if the history is malformed (see [`History::validate`]).
pub fn check_linearizability(
    history: &History,
    max_configurations: usize,
) -> Result<LinearizabilityReport, HistoryError> {
    history.validate()?;
    let mut report = LinearizabilityReport::default();
    for (key, ops) in project(history) {
        report.operations += ops.len();
        let (outcome, explored) = search(&ops, max_configurations);
        report.configurations += explored;
        match outcome {
            Search::Linearizable => {}
            Search::Undecided => report.undecided.push(key),
            Search::Stuck(deepest) => report.violations.push(NonLinearizable {
                key,
                linearized: deepest.linearized,
                value: deepest.value,
                blocked: deepest.blocked.iter().map(|&i| ops[i].id).collect(),
            }),
        }
    }
    Ok(report)
}

/// Splits the history into the compound operations of each register, sorted by invocation.
fn project(history: &History) -> BTreeMap<Key, Vec<RegOp>> {
    let mut by_key: BTreeMap<Key, Vec<RegOp>> = BTreeMap::new();
    for txn in &history.txns {
        if txn.outcome == Outcome::Fail {
            continue;
        }
        let required = txn.outcome == Outcome::Ok;
        // Without an interval nothing is known about when it ran: concurrent with everything.
        let (call, end) = txn.time.map_or((0, None), |t| (t.start, t.end));
        let ret = end.filter(|_| required).unwrap_or(NEVER);
        let mut steps: BTreeMap<Key, Vec<Step>> = BTreeMap::new();
        for op in &txn.ops {
            match *op {
                Op::Write { key, value } => steps.entry(key).or_default().push(Step::Write(value)),
                Op::ReadRegister { key, value } if required => {
                    let seen = match value {
                        RegisterRead::Unknown => continue,
                        RegisterRead::Nil => None,
                        RegisterRead::Value(v) => Some(v),
                    };
                    steps.entry(key).or_default().push(Step::Read(seen));
                }
                _ => {}
            }
        }
        for (key, steps) in steps {
            by_key.entry(key).or_default().push(RegOp {
                id: txn.id,
                steps,
                required,
                call,
                ret,
            });
        }
    }
    for ops in by_key.values_mut() {
        // An optional write nobody read never needs to be linearized (module docs); dropping
        // it keeps unobserved in-doubt commits from multiplying the configurations.
        let read: HashSet<Value> = ops
            .iter()
            .flat_map(|o| &o.steps)
            .filter_map(|s| match *s {
                Step::Read(seen) => seen,
                Step::Write(_) => None,
            })
            .collect();
        let observed = |o: &RegOp| {
            apply(&o.steps, None)
                .flatten()
                .is_some_and(|v| read.contains(&v))
        };
        ops.retain(|o| o.required || observed(o));
        ops.sort_by_key(|o| o.call);
    }
    by_key
}

/// The register model: runs a compound operation on `state`; `None` if one of its reads does
/// not return what the register holds at that point (the operation cannot be placed here).
fn apply(steps: &[Step], mut state: State) -> Option<State> {
    for step in steps {
        match *step {
            Step::Read(seen) if seen != state => return None,
            Step::Read(_) => {}
            Step::Write(v) => state = Some(v),
        }
    }
    Some(state)
}

/// The deepest configuration a failed search reached.
struct Deepest {
    linearized: usize,
    value: State,
    blocked: Vec<usize>,
}

enum Search {
    Linearizable,
    Stuck(Deepest),
    Undecided,
}

/// A configuration on the depth-first path: how it was entered and what is left to try.
struct Frame {
    /// The operation linearized to enter it and the register's value before (for the undo).
    via: Option<(usize, State)>,
    candidates: Vec<usize>,
    next: usize,
}

/// The minimal operations of the configuration `done` (module docs). `ops` is sorted by
/// invocation, so the scan stops at the first operation invoked after a pending one returned:
/// every later one is preceded by that one too, and no later one can precede an earlier one.
fn candidates(ops: &[RegOp], done: &[u64]) -> Vec<usize> {
    let mut first_return = NEVER;
    let mut out = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        if done[i / 64] >> (i % 64) & 1 == 1 {
            continue;
        }
        if op.call > first_return {
            break;
        }
        out.push(i);
        first_return = first_return.min(op.ret);
    }
    out
}

/// WGL search over the operations of one register; also returns the configurations explored.
fn search(ops: &[RegOp], max_configurations: usize) -> (Search, usize) {
    let mut done = vec![0u64; ops.len().div_ceil(64)];
    let mut state: State = None;
    let mut pending = ops.iter().filter(|o| o.required).count();
    // Configurations already entered: (linearized set, value). One that failed before fails
    // again, and one still on the path would only repeat it.
    let mut seen: HashSet<(Vec<u64>, State)> = HashSet::new();
    let root = candidates(ops, &done);
    let mut deepest = Deepest {
        linearized: 0,
        value: None,
        blocked: root.clone(),
    };
    let mut stack = vec![Frame {
        via: None,
        candidates: root,
        next: 0,
    }];
    while pending > 0 {
        let Some(frame) = stack.last_mut() else {
            return (Search::Stuck(deepest), seen.len());
        };
        let Some(&i) = frame.candidates.get(frame.next) else {
            // Dead end: undo the operation that led here and try its next sibling.
            if let Some((i, before)) = frame.via {
                done[i / 64] &= !(1 << (i % 64));
                state = before;
                pending += usize::from(ops[i].required);
            }
            stack.pop();
            continue;
        };
        frame.next += 1;
        let Some(after) = apply(&ops[i].steps, state) else {
            continue;
        };
        done[i / 64] |= 1 << (i % 64);
        if !seen.insert((done.clone(), after)) {
            done[i / 64] &= !(1 << (i % 64));
            continue;
        }
        if seen.len() > max_configurations {
            return (Search::Undecided, seen.len());
        }
        pending -= usize::from(ops[i].required);
        let next = candidates(ops, &done);
        // The stack holds one frame per linearized operation plus the root.
        if stack.len() > deepest.linearized {
            deepest = Deepest {
                linearized: stack.len(),
                value: after,
                blocked: next.clone(),
            };
        }
        stack.push(Frame {
            via: Some((i, state)),
            candidates: next,
            next: 0,
        });
        state = after;
    }
    (Search::Linearizable, seen.len())
}
