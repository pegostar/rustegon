// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Elle rw-register workload on the single-range coordinator, with optional seeded faults
//! (TC-TXN-001; FR-TXN-001/002). See the parent module for the execution model.
//!
//! # Workload
//! `clients` clients each run planned transactions of 1–4 operations, each a read or a write of
//! one of `registers` registers. Every written value is unique in the whole history (one global
//! counter, never reused by a retry), so a read names its writer and the checker can infer wr
//! edges and, with `WritesFollowReads`, part of the version order.
//!
//! # Recording (the client's view, Elle's `ok` / `fail` / `info`)
//! One history transaction per **attempt**:
//! - `Ok`: `commit` returned. Its interval is `[begin, acknowledgement]` on a logical clock that
//!   ticks at every begin and acknowledgement.
//! - `Fail`: the attempt ended before its commit proposal (any error from an operation, a commit
//!   error other than `RGN-2006`, an abandoned attempt at a crash). Such an attempt can never
//!   commit: only the commit command turns intents into versions, and a restart starts a new
//!   epoch whose predecessor's intents never commit. Its writes are recorded, so a committed read
//!   of one of them is reported as G1a.
//! - `Info`: `commit` returned `RGN-2006` (the proposal failed after it may have been logged).
//!   The driver then reopens the store; the recovery read decides the outcome — all its writes
//!   visible: it committed (recorded as `Ok` without an acknowledgement time); none visible: it
//!   did not (`Fail`); some visible: **partial commit**, an atomicity violation. Exactly one
//!   commit can be in doubt per store epoch: the failed proposal poisons the log (or the file
//!   system is halted), and the reopen follows in the same step.
//!
//! # Retries
//! `RGN-2001` restarts the same transaction (next epoch, `Txn::restart`, which keeps its older
//! intents as locks); other retryable aborts (`RGN-2002` conflict / deadlock / `timeout_pushed`,
//! `RGN-2005`, `RGN-2008`) and storage errors start a new transaction for the same plan; a
//! plan is abandoned after [`MAX_ATTEMPTS`] attempts. `RGN-2003` (the transaction's own timeout)
//! abandons the plan.
//!
//! # Faults (seeded, at most one armed at a time)
//! Before each step, with small probabilities: arm a crash point (`halt_after_ops`; the next
//! mutating file operations fail, then the store is power-cut in a seeded [`CrashMode`] and
//! reopened), arm an I/O error (`EIO` on the next `sync` or `append`, then power cut and reopen),
//! cut the power now, restart the process now (reopen without losing unsynced data), or pause
//! the clients for twice the liveness timeout (their transactions expire and are pushed). Some
//! plans get a short transaction timeout (`RGN-2003`).
//!
//! With a Raft group of several replicas (`RegisterConfig::replicas`) the network and the other
//! replicas are faulty too, and `RegisterConfig::{snapshot, membership, transfer, disk_loss}`
//! add long outages, replica replacements, leader transfers and whole-disk losses (see the
//! fields).
//!
//! # Invariants checked after every reopen and at the end
//! - **Durability / no resurrection**: the recovery read of every register returns exactly the
//!   value of the last committed write (acknowledged, or in-doubt resolved as committed), or nil.
//!   Per register, commit order equals acknowledgement order: a write to a register held by
//!   another open transaction's intent waits for it (see the scheduler), so two transactions are
//!   never both writing one register.
//! - **Atomicity** of the in-doubt commit (above).
//! - **Status after a restart** (FR-TXN-005/006, PD-121): before the recovery read, every
//!   attempt of the ended store epoch is asked for its persisted outcome
//!   (`TxnCoordinator::orphan_status`, which durably aborts expired `PENDING` records, as
//!   `TransactionService.Status` does). An attempt that committed (acknowledged, or in doubt and
//!   resolved committed) must have no outcome at all (its record went with its commit): it is
//!   never reported aborted. The recovery read then runs on the store those aborts changed.
//! - **Commit timestamps** of acknowledged writes increase per register (MVCC monotonicity).
//! - The whole history passes the Elle checker at the strongest model the isolation level
//!   promises (transaction-management.md §4.2): SERIALIZABLE → serializable and strict
//!   serializable (all transactions share the registers, and on one node the HLC orders every
//!   transaction after the acknowledged ones), SNAPSHOT → snapshot isolation, READ COMMITTED →
//!   read committed. Checker limits respected: lost update is flagged from SNAPSHOT up only;
//!   rw-register cannot order blind writes (G0 and most G2 are invisible here).
//! - **Linearizability per register** (TC-REP-001, PD-352; `RegisterConfig::wgl`): at
//!   SERIALIZABLE the WGL check of [`checker::check_linearizability`] runs after Elle. Every
//!   committed attempt is, on each register it touched, one compound operation over its
//!   `[begin, acknowledgement]` interval; this holds for multi-register transactions too,
//!   because strict serializability orders whole transactions (soundness argument in
//!   `checker::linearizability`), and Elle stays for what spans registers. What this workload
//!   provides for the check to bite: **blind writes** (`Step::Write` of a register the plan did
//!   not read; Elle cannot order two of them, WGL does by real time), **unique values** (a
//!   read names its write, which keeps the search near-linear), and intervals from one
//!   logical clock. Not run at SNAPSHOT / READ COMMITTED (not implied there). The bank variant
//!   gains little (transfers read before they write, so Elle already orders them); the check
//!   runs there anyway. All clients go through the one coordinator of the current leader, so
//!   a stale read served by a deposed leader cannot occur in these histories.
//! - **Deposed leader probe** (TC-REP-016, `RegisterConfig::leases`; replication.md §4): the
//!   group runs under leader leases (a lease of 400 ms of simulated time, node clocks up to
//!   16 ms apart, one tick of every node per driver step) and the coordinator opens only on a
//!   replica whose lease is usable. Half of the partitions also stall the cut-off home
//!   replica: it stops ticking, so it never learns that it lost its quorum and only the lease
//!   clock rule can stop it from serving. Once per such partition (`Driver::lease_step`) the
//!   time of a whole lease passes, the other replicas are run until one took the lease over,
//!   and a **second coordinator** on that replica commits a blind write of a register; then
//!   the same register is read through the first coordinator, still open on the deposed
//!   leaseholder. Both transactions are recorded in this history on its one logical clock:
//!   a read served there would return the overwritten value after the write was
//!   acknowledged, which WGL rejects. Under leases a refusal (`RGN-3001`) is accepted without
//!   an injected fault (a lease lapses when a client stall jumps the clock past it) and
//!   answered by a reopen, which waits for a usable lease.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    sync::Arc,
    time::Duration,
};

use rustegon_mvcc::{ReplicaError, Timestamp};
use rustegon_txn::{
    AbortReason, Isolation, OrphanStatus, Txn as DbTxn, TxnConfig, TxnError, TxnOptions,
};

use super::{
    clock::SimClock,
    isolation_name,
    rng::{SimRng, mix},
    store::{Peers, Reconfig, Store, register_key},
};
use crate::{
    CrashMode, SimFileSystem,
    checker::{
        self, Anomaly, CheckOptions, CheckReport, ConsistencyModel, DEFAULT_MAX_CONFIGURATIONS,
        History, HistoryError, Key, LinearizabilityReport, NonLinearizable, Op, Outcome, Txn,
        TxnId, Value,
    },
};

/// Virtual start time: 2026-01-01T00:00:00Z.
const START: Duration = Duration::from_hours(490_896);
/// Base clock tick per reading (see `clock.rs`).
const TICK: Duration = Duration::from_micros(10);
/// `txn.liveness_timeout` of the workload: long against a client action (microseconds of
/// virtual time), short enough that a pause or a forced wait expires holders quickly.
const LIVENESS: Duration = Duration::from_millis(50);
/// Clock advance per reading in a wait loop (`clock.rs`): a wait iteration makes 2–3 readings,
/// so the waiter's heartbeat gap stays below [`LIVENESS`] while the holder's idleness grows.
const STALL_TICK: Duration = Duration::from_millis(10);
/// Real-time slice of the coordinator's wait loop: zero. Waits only happen when every client is
/// blocked (a forced wait); nothing can wake the waiter but virtual time, so it spins on the
/// clock instead of sleeping (which would also make the run's speed depend on the OS timer).
const WAIT_SLICE: Duration = Duration::ZERO;
/// Steps between two maintenance runs (flush, compact, purge).
const MAINTENANCE_EVERY: u64 = 32;
/// Steps between two closed timestamps the home replica publishes (leases only, TC-REP-006).
const CLOSE_EVERY: u64 = 4;
/// How far those closed timestamps trail the home node's clock: the liveness timeout, above
/// the node clock offsets, so that only transactions about to expire anyway are pushed.
const CLOSED_TS_TARGET: Duration = LIVENESS;
/// Attempts of one plan before it is abandoned.
pub const MAX_ATTEMPTS: u32 = 25;
/// Attempts of the recovery read.
const READ_ALL_ATTEMPTS: u32 = 50;
/// Peer pumps (1 ms of simulated time each) allowed for the status of an attempt after a
/// reopen: a lease handed to a transfer target that did not take the leadership stalls the
/// range until it expires (replication.md §4), 400 ms in the simulation; two seconds cover it
/// with an election on top.
const ORPHAN_STATUS_PUMPS: u32 = 2_000;
/// Steps allowed per planned transaction before the run stops planning (a liveness guard; the
/// workload normally needs fewer than ten).
const STEPS_PER_TXN: u64 = 200;

/// Parameters of one run.
// Independent switches of a run, one per CLI flag: no state machine hides among them.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterConfig {
    /// Seed of every random choice of the run.
    pub seed: u64,
    /// Isolation level of every transaction.
    pub isolation: Isolation,
    /// Whether to inject faults.
    pub faults: bool,
    /// Number of registers (keys).
    pub registers: u64,
    /// Concurrent clients.
    pub clients: usize,
    /// Planned transactions.
    pub txns: usize,
    /// After an injected `EIO`, sometimes restart the process instead of cutting the power.
    ///
    /// On by default. It found a recovery bug of the Raft log store (M2 T10): `LogStore::open`
    /// accepted the readable but never-synced tail a failed sync left in the last segment, then
    /// started a new segment without syncing the old one; a later power cut tore that tail and
    /// the next open failed with `RGN-5002` or reported a gap. Fixed by syncing every recovered
    /// segment at open (`rustegon-raft` `recovery::sync_recovered`); `tests/workload.rs` keeps
    /// a regression test (seed `0xa`).
    pub io_restart: bool,
    /// Serve the range with a Raft group of one voter (`RaftReplica`) instead of the Raft-less
    /// `LocalReplica` (FR-REP-001): same contract, the M5 code path.
    pub raft: bool,
    /// Voters of the Raft group when `raft` is set (default 1). The replica on the faulted disk
    /// holds the coordinator and leads; the others never crash, and a commit needs a majority.
    pub replicas: u64,
    /// With several replicas: when the coordinator's node goes down, the coordinator reopens on
    /// whichever replica leads instead of the leadership coming back (TC-REP-001/002). The
    /// faulted disk moves with it.
    pub failover: bool,
    /// The bank variant (TC-REP-002 / AC-REP-001, bank half): the registers are accounts, a
    /// plan is a transfer (read two accounts, write one minus an amount and the other plus it)
    /// or a read of every account. A value carries a unique write id in its high 32 bits, so
    /// the history stays a register history for the checker, and the balance in its low 32
    /// bits (an absent account holds [`BANK_INITIAL`]). At SNAPSHOT and SERIALIZABLE the sum of
    /// the balances must be constant in every committed read of every account and after every
    /// reopen (READ COMMITTED allows lost updates, so only the checker runs there).
    pub bank: bool,
    /// The snapshot scenario (TC-REP-004, TC-REP-007; with several replicas and faults): the
    /// leader keeps only a few entries for a lagging follower, and now and then one of the
    /// replicas other than the coordinator's goes down for hundreds of pumps while the writes go
    /// on, so the log is purged past it; when it restarts it catches up by installing a
    /// snapshot. Every pump checks on every node that the log was never purged past what its
    /// engine holds in SSTs.
    pub snapshot: bool,
    /// The membership nemesis (TC-REP-003, TC-REP-009; with several replicas and faults): while
    /// the transactions run, a new replica on an empty disk is added as a learner, catches up
    /// (by a snapshot when `snapshot` made the leader purge what it needs) and is swapped in
    /// for a voter by joint consensus, a few times per run.
    pub membership: bool,
    /// The leader-transfer nemesis (TC-REP-008; with several replicas and faults): now and
    /// then the leader is asked to hand its leadership to another voter while the coordinator
    /// keeps proposing on it.
    pub transfer: bool,
    /// The whole-disk-loss nemesis (AC-REP-001; with several replicas and faults): a replica
    /// loses its disk for good, one at a time (the coordinator's own replica too, with
    /// `failover`), is removed from the group and rebuilt as a new replica.
    pub disk_loss: bool,
    /// Run the WGL linearizability check per register at SERIALIZABLE (module docs,
    /// "Linearizability per register"). On by default; off only to measure its cost.
    pub wgl: bool,
    /// Run the Raft group under leader leases with the deposed-leader probe of a second
    /// coordinator (module docs, "Deposed leader probe"; TC-REP-016). With several replicas,
    /// faults and `failover`; not with the bank variant (the probe writes blindly).
    pub leases: bool,
    /// With `leases`: epoch leases (ADR-045) over liveness records heartbeated into a
    /// linearizable table standing for range 1 (PD-682); the probe's take-over then needs the
    /// holder's epoch incremented first.
    pub epoch_leases: bool,
}

/// The balance of an account that was never written (bank variant).
pub const BANK_INITIAL: u64 = 1_000_000;

/// The balance part of a register value (bank variant).
fn balance(v: Option<Value>) -> u64 {
    v.map_or(BANK_INITIAL, |v| v & 0xFFFF_FFFF)
}

impl RegisterConfig {
    /// Default sizes: 4 registers, 4 clients, 150 transactions.
    #[must_use]
    pub fn new(seed: u64, isolation: Isolation, faults: bool) -> Self {
        Self {
            seed,
            isolation,
            faults,
            registers: 4,
            clients: 4,
            txns: 150,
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
        }
    }

    /// The workload name used by the CLI.
    #[must_use]
    pub fn workload_name(&self) -> &'static str {
        if self.faults {
            "rw-register-faults"
        } else {
            "rw-register"
        }
    }

    /// The command line that reruns exactly this configuration.
    #[must_use]
    pub fn reproduce_command(&self) -> String {
        format!(
            "cargo run -p rustegon-sim -- --workload {} --isolation {} --seed {:#x} \
             --registers {} --clients {} --txns {}{}",
            self.workload_name(),
            isolation_name(self.isolation),
            self.seed,
            self.registers,
            self.clients,
            self.txns,
            // The CLI's flag is the negative one (it rejected the `--io-restart` printed before).
            if self.io_restart {
                ""
            } else {
                " --no-io-restart"
            }
        ) + &if self.raft {
            format!(
                " --raft --replicas {}{}",
                self.replicas,
                if self.failover { " --failover" } else { "" }
            )
        } else {
            String::new()
        } + if self.bank { " --bank" } else { "" }
            + if self.snapshot { " --snapshot" } else { "" }
            + if self.membership { " --membership" } else { "" }
            + if self.transfer { " --transfer" } else { "" }
            + if self.disk_loss { " --disk-loss" } else { "" }
            + if self.wgl { "" } else { " --no-wgl" }
            + if self.leases { " --leases" } else { "" }
    }
}

/// Counters of one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunStats {
    /// Driver steps.
    pub steps: u64,
    /// Acknowledged commits (excluding recovery reads).
    pub committed: u64,
    /// Attempts recorded as failed.
    pub failed: u64,
    /// Commits with unknown outcome (`RGN-2006`).
    pub indeterminate: u64,
    /// In-doubt commits found committed at recovery.
    pub resolved_committed: u64,
    /// In-doubt commits found not committed at recovery.
    pub resolved_aborted: u64,
    /// `RGN-2001` restarts.
    pub conflict_restarts: u64,
    /// Attempts aborted because their heartbeat expired (`timeout_pushed`).
    pub expired: u64,
    /// Attempts that exceeded their own timeout (`RGN-2003`).
    pub timeouts: u64,
    /// Plans abandoned after [`MAX_ATTEMPTS`] attempts.
    pub abandoned: u64,
    /// Steps where every client was blocked and one was run into a wait anyway.
    pub forced_waits: u64,
    /// Steps where every client was blocked and one rolled back.
    pub client_rollbacks: u64,
    /// Power cuts (`SimFileSystem::crash`).
    pub crashes: u64,
    /// Reopens without power loss.
    pub process_restarts: u64,
    /// Armed crash points.
    pub crash_points: u64,
    /// Injected I/O errors.
    pub io_faults: u64,
    /// Client pauses.
    pub pauses: u64,
    /// Maintenance runs.
    pub maintenance: u64,
    /// Attempts of an ended store epoch whose persisted outcome was `ABORTED` after the reopen.
    pub orphans_aborted: u64,
    /// Partitions that cut the coordinator's replica off from the rest of its Raft group.
    pub partitions: u64,
    /// Reopens of the coordinator's node that found another replica leading its group.
    pub leader_moves: u64,
    /// Long outages of a replica other than the coordinator's (snapshot scenario).
    pub outages: u64,
    /// Snapshots installed by any replica (TC-REP-004).
    pub snapshots: u64,
    /// Snapshots a leader generated into an encrypted staging file and a replica installed
    /// from it (PD-296).
    pub staged_snapshots: u64,
    /// Snapshot installs failed by an injected fault and recovered by reopening the range
    /// alone (PD-310 (c)).
    pub failed_installs: u64,
    /// Replicas swapped into the group for another one by joint consensus (TC-REP-003).
    pub replacements: u64,
    /// Learners promoted after they installed a snapshot (TC-REP-009).
    pub snapshot_promotions: u64,
    /// Replicas that lost their whole disk (AC-REP-001).
    pub disk_losses: u64,
    /// Of those, losses of the disk of the coordinator's own replica.
    pub home_disk_losses: u64,
    /// Requested leader transfers that completed (TC-REP-008).
    pub leader_transfers: u64,
    /// Register operations the WGL linearizability check covered.
    pub wgl_operations: u64,
    /// Registers whose WGL search hit its bound (neither accepted nor rejected).
    pub wgl_undecided: u64,
    /// Deposed-leader probes: writes the second coordinator had acknowledged on the replica
    /// that took the lease over, each followed by a read through the deposed leaseholder.
    pub deposed_probes: u64,
    /// Those reads the deposed leaseholder refused.
    pub deposed_reads_refused: u64,
    /// Those reads it served (the checkers judge them).
    pub deposed_reads_served: u64,
    /// Liveness epochs incremented to take an epoch lease over (`epoch_leases`, ADR-045).
    pub epoch_increments: u64,
    /// Closed timestamps the home replica published and applied (leases only, TC-REP-006).
    pub closed_published: u64,
}

impl RunStats {
    /// Adds `other` into `self`.
    pub fn add(&mut self, other: &Self) {
        self.steps += other.steps;
        self.committed += other.committed;
        self.failed += other.failed;
        self.indeterminate += other.indeterminate;
        self.resolved_committed += other.resolved_committed;
        self.resolved_aborted += other.resolved_aborted;
        self.conflict_restarts += other.conflict_restarts;
        self.expired += other.expired;
        self.timeouts += other.timeouts;
        self.abandoned += other.abandoned;
        self.forced_waits += other.forced_waits;
        self.client_rollbacks += other.client_rollbacks;
        self.crashes += other.crashes;
        self.process_restarts += other.process_restarts;
        self.crash_points += other.crash_points;
        self.io_faults += other.io_faults;
        self.pauses += other.pauses;
        self.maintenance += other.maintenance;
        self.orphans_aborted += other.orphans_aborted;
        self.partitions += other.partitions;
        self.leader_moves += other.leader_moves;
        self.outages += other.outages;
        self.snapshots += other.snapshots;
        self.staged_snapshots += other.staged_snapshots;
        self.failed_installs += other.failed_installs;
        self.replacements += other.replacements;
        self.snapshot_promotions += other.snapshot_promotions;
        self.disk_losses += other.disk_losses;
        self.home_disk_losses += other.home_disk_losses;
        self.leader_transfers += other.leader_transfers;
        self.wgl_operations += other.wgl_operations;
        self.wgl_undecided += other.wgl_undecided;
        self.deposed_probes += other.deposed_probes;
        self.deposed_reads_refused += other.deposed_reads_refused;
        self.deposed_reads_served += other.deposed_reads_served;
        self.epoch_increments += other.epoch_increments;
        self.closed_published += other.closed_published;
    }
}

/// Result of a successful run.
#[derive(Debug, Clone)]
pub struct RunReport {
    /// The configuration run.
    pub config: RegisterConfig,
    /// The recorded history.
    pub history: History,
    /// Counters.
    pub stats: RunStats,
    /// One checker report per model checked (all valid).
    pub reports: Vec<CheckReport>,
    /// The WGL report (no violation), when the check ran.
    pub linearizability: Option<LinearizabilityReport>,
}

/// Why a run failed.
#[derive(Debug, Clone)]
pub enum FailureKind {
    /// The checker found anomalies the model forbids.
    Anomalies {
        /// The model violated.
        model: ConsistencyModel,
        /// The forbidden anomalies.
        forbidden: Vec<Anomaly>,
    },
    /// The WGL check found registers whose operations have no linearization.
    NotLinearizable(Vec<NonLinearizable>),
    /// After a reopen a register does not hold the last committed value: an acknowledged write
    /// was lost, or a write that never committed became visible.
    RecoveryMismatch {
        /// The register.
        key: Key,
        /// The last committed value (`None`: never written).
        expected: Option<Value>,
        /// What the recovery read returned.
        found: Option<Value>,
    },
    /// An in-doubt commit is visible on some of its registers only.
    PartialCommit {
        /// The history transaction.
        txn: TxnId,
        /// Registers showing its write.
        visible: Vec<Key>,
        /// Registers not showing it.
        missing: Vec<Key>,
    },
    /// Two acknowledged writes of one register did not get increasing commit timestamps.
    TimestampOrder {
        /// The register.
        key: Key,
        /// Commit timestamp of the earlier acknowledged write.
        earlier: Timestamp,
        /// Commit timestamp of the later one.
        later: Timestamp,
    },
    /// A committed transaction still had a persisted outcome after a reopen (it could be
    /// reported aborted, PD-121).
    CommittedOrphan {
        /// The history transaction.
        txn: TxnId,
        /// The outcome found.
        found: OrphanStatus,
    },
    /// Bank variant: the balances did not add up to the total.
    BankSum {
        /// Where: a committed read of every account, or the recovery read.
        at: &'static str,
        /// The sum found.
        found: u64,
        /// The constant total.
        expected: u64,
    },
    /// The store could not be (re)opened or read after a reopen.
    Recovery(String),
    /// An error the workload does not expect (a bug, or a storage error without a fault).
    Unexpected(String),
    /// The recorded history is malformed (a workload bug).
    History(HistoryError),
}

impl fmt::Display for FailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anomalies { model, forbidden } => {
                write!(f, "{} anomalies forbidden by {model:?}:", forbidden.len())?;
                for a in forbidden.iter().take(5) {
                    write!(f, "\n    {a:?}")?;
                }
                Ok(())
            }
            Self::NotLinearizable(violations) => {
                write!(f, "{} registers not linearizable (WGL):", violations.len())?;
                for v in violations {
                    write!(f, "\n    {v:?}")?;
                }
                Ok(())
            }
            Self::RecoveryMismatch {
                key,
                expected,
                found,
            } => write!(
                f,
                "after reopen register {key} holds {found:?}, last committed value {expected:?}"
            ),
            Self::PartialCommit {
                txn,
                visible,
                missing,
            } => write!(
                f,
                "in-doubt transaction {txn} partially committed: visible on {visible:?}, \
                 missing on {missing:?}"
            ),
            Self::TimestampOrder {
                key,
                earlier,
                later,
            } => write!(
                f,
                "register {key}: acknowledged write at {later:?} after one at {earlier:?}"
            ),
            Self::CommittedOrphan { txn, found } => write!(
                f,
                "committed transaction {txn} has persisted outcome {found:?} after reopen"
            ),
            Self::BankSum {
                at,
                found,
                expected,
            } => write!(
                f,
                "bank balances sum to {found} instead of {expected} ({at})"
            ),
            Self::Recovery(msg) => write!(f, "recovery failed: {msg}"),
            Self::Unexpected(msg) => write!(f, "unexpected error: {msg}"),
            Self::History(e) => write!(f, "malformed history: {e}"),
        }
    }
}

/// A failed run, with what is needed to reproduce it.
#[derive(Debug, Clone)]
pub struct Failure {
    /// The configuration that failed (its seed reproduces the run).
    pub config: RegisterConfig,
    /// What went wrong.
    pub kind: FailureKind,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} workload failed (seed {:#x}, isolation {}): {}\n  reproduce: {}",
            self.config.workload_name(),
            self.config.seed,
            isolation_name(self.config.isolation),
            self.kind,
            self.config.reproduce_command()
        )
    }
}

impl std::error::Error for Failure {}

/// The models a history of `isolation` must satisfy (module docs).
#[must_use]
pub fn models(isolation: Isolation) -> &'static [ConsistencyModel] {
    match isolation {
        Isolation::Serializable => &[
            ConsistencyModel::Serializable,
            ConsistencyModel::StrictSerializable,
        ],
        Isolation::Snapshot => &[ConsistencyModel::Snapshot],
        Isolation::ReadCommitted => &[ConsistencyModel::ReadCommitted],
    }
}

/// Runs the rw-register workload described by `config` and checks it.
///
/// # Errors
/// A [`Failure`] naming the seed and the reproduction command.
pub fn run_rw_register(config: &RegisterConfig) -> Result<RunReport, Failure> {
    let fail = |kind| Failure {
        config: config.clone(),
        kind,
    };
    let mut driver = Driver::new(config.clone()).map_err(fail)?;
    driver.run().map_err(fail)?;
    if let Some(peers) = &driver.peers {
        peers
            .converge()
            .map_err(|e| fail(FailureKind::Unexpected(e)))?;
    }
    let Driver {
        history,
        mut stats,
        peers,
        ..
    } = driver;
    stats.partitions = peers.as_ref().map_or(0, |p| p.partitions());
    stats.leader_moves = peers.as_ref().map_or(0, |p| p.leader_moves());
    stats.epoch_increments = peers.as_ref().map_or(0, |p| p.epoch_increments());
    stats.outages = peers.as_ref().map_or(0, |p| p.outages());
    stats.snapshots = peers.as_ref().map_or(0, |p| p.snapshots());
    stats.staged_snapshots = peers.as_ref().map_or(0, |p| p.staged_snapshots());
    stats.failed_installs = peers.as_ref().map_or(0, |p| p.failed_installs());
    stats.replacements = peers.as_ref().map_or(0, |p| p.replacements());
    stats.snapshot_promotions = peers.as_ref().map_or(0, |p| p.snapshot_promotions());
    stats.disk_losses = peers.as_ref().map_or(0, |p| p.disk_losses());
    stats.home_disk_losses = peers.as_ref().map_or(0, |p| p.home_disk_losses());
    stats.leader_transfers = peers.as_ref().map_or(0, |p| p.transfers());
    let history = History::new(history);
    let mut reports = Vec::new();
    for &model in models(config.isolation) {
        let report = checker::check(&history, &CheckOptions::new(model))
            .map_err(|e| fail(FailureKind::History(e)))?;
        if !report.is_valid() {
            return Err(fail(FailureKind::Anomalies {
                model,
                forbidden: report.forbidden,
            }));
        }
        reports.push(report);
    }
    // Sound only where strict serializability is promised (`checker::linearizability`).
    let strict = models(config.isolation).contains(&ConsistencyModel::StrictSerializable);
    let mut linearizability = None;
    if config.wgl && strict {
        let report = checker::check_linearizability(&history, DEFAULT_MAX_CONFIGURATIONS)
            .map_err(|e| fail(FailureKind::History(e)))?;
        if !report.is_valid() {
            return Err(fail(FailureKind::NotLinearizable(report.violations)));
        }
        stats.wgl_operations = report.operations as u64;
        stats.wgl_undecided = report.undecided.len() as u64;
        linearizability = Some(report);
    }
    Ok(RunReport {
        config: config.clone(),
        history,
        stats,
        reports,
        linearizability,
    })
}

/// One operation of a plan.
#[derive(Debug, Clone, Copy)]
enum Step {
    Read(Key),
    Write(Key),
    /// Bank variant: write the balance this attempt read from the account plus `delta`.
    Add(Key, i64),
}

impl Step {
    fn key(self) -> Key {
        match self {
            Self::Read(k) | Self::Write(k) | Self::Add(k, _) => k,
        }
    }
}

/// A planned transaction, retried until it commits or is abandoned.
#[derive(Debug)]
struct Plan {
    steps: Vec<Step>,
    attempts: u32,
    timeout: Option<Duration>,
}

/// The attempt in progress: what the client has observed so far.
#[derive(Debug)]
struct Attempt {
    id: TxnId,
    /// The engine transaction of the attempt.
    engine: [u8; 16],
    start: u64,
    next: usize,
    ops: Vec<Op>,
    /// What the attempt read, per register (bank variant: the balances it transfers from).
    seen: BTreeMap<Key, Option<Value>>,
}

#[derive(Default)]
struct Client {
    plan: Option<Plan>,
    txn: Option<DbTxn>,
    attempt: Option<Attempt>,
    /// Registers on which the open transaction may hold intents, over all its epochs (a
    /// restart keeps older intents as locks). Over-approximate: a failed write counts.
    held: BTreeSet<Key>,
}

/// An armed fault that has not taken effect yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Armed {
    Halt,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reopen {
    /// Process restart: unsynced data survives (unless a fault forces a power cut).
    Restart,
    /// Power cut.
    PowerLoss,
    /// The node's whole disk is lost (a power cut when the nemesis cannot run now).
    DiskLoss,
}

/// The single-threaded workload driver (module docs).
struct Driver {
    config: RegisterConfig,
    rng: SimRng,
    fs: Arc<SimFileSystem>,
    clock: Arc<SimClock>,
    txn_config: TxnConfig,
    /// The Raft group of the range when the run uses one (`RegisterConfig::raft`).
    peers: Option<Arc<Peers>>,
    store: Option<Store>,
    store_epoch: u64,
    clients: Vec<Client>,
    history: Vec<Txn>,
    next_value: Value,
    next_id: TxnId,
    /// Logical real-time clock of the history (ticks at begins and acknowledgements).
    time: u64,
    planned: usize,
    /// Last committed value per register (absent: never written).
    latest: BTreeMap<Key, Value>,
    /// Commit timestamp of the last acknowledged write per register.
    last_commit_ts: BTreeMap<Key, Timestamp>,
    /// The last closed timestamp the home replica published (leases only, TC-REP-006).
    last_closed: Option<Timestamp>,
    /// History indices of in-doubt commits of the current store epoch.
    in_doubt: Vec<usize>,
    /// History index and engine transaction of every attempt recorded in the current store
    /// epoch.
    epoch_attempts: Vec<(usize, [u8; 16])>,
    armed: Option<Armed>,
    needs_reopen: bool,
    stats: RunStats,
}

impl Driver {
    fn new(config: RegisterConfig) -> Result<Self, FailureKind> {
        let fs = Arc::new(SimFileSystem::new());
        let clock = Arc::new(SimClock::new(START, TICK, STALL_TICK));
        let txn_config = TxnConfig {
            liveness_timeout: LIVENESS,
            heartbeat_interval: LIVENESS / 5,
            wait_slice: WAIT_SLICE,
            ..TxnConfig::default()
        };
        let peers = if config.raft {
            // The network and the other replicas are faulty only in a group of several.
            let fault_seed =
                (config.faults && config.replicas > 1).then(|| mix(config.seed ^ 0x9e37));
            let peers = Peers::new(
                config.replicas,
                fault_seed,
                config.failover,
                config.snapshot,
                Reconfig::new(
                    config.membership,
                    config.transfer,
                    config.disk_loss,
                    config.replicas.max(1) + 1,
                ),
                &fs,
                config.leases.then_some(&clock),
                config.leases && config.epoch_leases,
            )
            .map_err(|e| FailureKind::Recovery(format!("opening the replicas: {e}")))?;
            Some(peers)
        } else {
            None
        };
        let store = Store::open(
            &fs,
            &clock,
            txn_config.clone(),
            mix(config.seed ^ 1),
            peers.as_ref(),
        )
        .map_err(|e| FailureKind::Recovery(format!("initial open: {e}")))?;
        if let Some(peers) = &peers {
            peers.unsteady();
        }
        let fs = Arc::clone(&store.disk);
        let clients = (0..config.clients).map(|_| Client::default()).collect();
        Ok(Self {
            rng: SimRng::new(config.seed),
            config,
            fs,
            clock,
            txn_config,
            peers,
            store: Some(store),
            store_epoch: 1,
            clients,
            history: Vec::new(),
            next_value: 1,
            next_id: 0,
            time: 0,
            planned: 0,
            latest: BTreeMap::new(),
            last_commit_ts: BTreeMap::new(),
            last_closed: None,
            in_doubt: Vec::new(),
            epoch_attempts: Vec::new(),
            armed: None,
            needs_reopen: false,
            stats: RunStats::default(),
        })
    }

    fn run(&mut self) -> Result<(), FailureKind> {
        let max_steps = STEPS_PER_TXN.saturating_mul(self.config.txns as u64);
        while !self.done() && self.stats.steps < max_steps {
            self.step()?;
        }
        // A final restart checks that everything acknowledged survives it (a power cut if a
        // fault is still armed: only a crash clears it).
        self.reopen(Reopen::Restart)
    }

    fn done(&self) -> bool {
        self.planned >= self.config.txns && self.clients.iter().all(|c| c.plan.is_none())
    }

    fn step(&mut self) -> Result<(), FailureKind> {
        self.stats.steps += 1;
        self.clock.begin_step();
        if self.config.faults {
            self.inject_fault()?;
        }
        if self.stats.steps.is_multiple_of(MAINTENANCE_EVERY) {
            self.maintain()?;
        }
        if self.config.leases && !self.needs_reopen && !self.fs.is_halted() {
            self.lease_step()?;
        }
        if !self.needs_reopen
            && !self.fs.is_halted()
            && let Some(c) = self.pick_client()?
        {
            // Stalled readings are for waits inside one client action only (clock.rs).
            self.clock.begin_step();
            self.advance(c)?;
        }
        if self.needs_reopen || self.fs.is_halted() {
            self.reopen(Reopen::Restart)?;
        }
        Ok(())
    }

    fn store(&self) -> Result<&Store, FailureKind> {
        self.store
            .as_ref()
            .ok_or_else(|| FailureKind::Unexpected("store not open".into()))
    }

    fn tick(&mut self) -> u64 {
        self.time += 1;
        self.time
    }

    fn new_attempt(&mut self, engine: [u8; 16]) -> Attempt {
        let id = self.next_id;
        self.next_id += 1;
        Attempt {
            id,
            engine,
            start: self.tick(),
            next: 0,
            ops: Vec::new(),
            seen: BTreeMap::new(),
        }
    }

    /// Whether storage errors are explained by an injected fault.
    fn fault_active(&self) -> bool {
        self.armed.is_some()
            || self.fs.is_halted()
            || self.peers.as_ref().is_some_and(|p| p.disturbed())
    }

    // ---- faults ------------------------------------------------------------------------------

    fn inject_fault(&mut self) -> Result<(), FailureKind> {
        if self.armed.is_some() || self.needs_reopen {
            return Ok(());
        }
        let r = self.rng.below(1000);
        if r < 10 {
            // Crash point: one of the next few mutating file operations fails, and so does
            // every later one, until the power cut of the reopen.
            self.fs.halt_after_ops(self.rng.below(24));
            self.armed = Some(Armed::Halt);
            self.stats.crash_points += 1;
        } else if r < 18 {
            if self.rng.below(2) == 0 {
                self.fs.fail_next_syncs(1);
            } else {
                self.fs.fail_next_appends(1);
            }
            self.armed = Some(Armed::Io);
            self.stats.io_faults += 1;
        } else if r < 23 {
            self.reopen(Reopen::PowerLoss)?;
        } else if r < 28 {
            self.reopen(Reopen::Restart)?;
        } else if r < 40 {
            // The clients stall: every open transaction misses its heartbeat and is aborted by
            // the next one meeting its intents, or by itself on its next operation.
            self.clock.advance(LIVENESS * 2);
            self.stats.pauses += 1;
        } else if r < 43 && self.config.disk_loss && self.config.failover {
            self.reopen(Reopen::DiskLoss)?;
        }
        Ok(())
    }

    /// Under leases (module docs, "Deposed leader probe"): the nodes tick whether or not a
    /// client waits for them, as a node's ticker does, so a holder extends its lease as the
    /// clock moves; then the probe, when a partition allows it.
    fn lease_step(&mut self) -> Result<(), FailureKind> {
        let Some(peers) = self.peers.clone().filter(|p| p.leased()) else {
            return Ok(());
        };
        peers.pump();
        // Fails the run at once (a broken store would only surface at the next maintenance,
        // which a fault in flight turns into a reopen).
        let broken = peers.closed_violations();
        if broken > 0 {
            return Err(FailureKind::Unexpected(format!(
                "{broken} closed-timestamp promises broken (TC-REP-006)"
            )));
        }
        // TC-REP-006: the home replica publishes closed timestamps now and then (rustegond's
        // publisher); every replica checks them as it applies (`Peers::pump`). Not while a
        // fault is armed: the publication would take the fault meant for a client's proposal.
        if self.armed.is_none() && self.stats.steps.is_multiple_of(CLOSE_EVERY) {
            // Refusals (no lease, a partition, a leader change) are expected; a broken store
            // fails the next client action.
            let published = self
                .store()?
                .co
                .publish_closed_timestamps(CLOSED_TS_TARGET, &|_| true);
            // One range: its bound comes from its intents (PD-578 (a)), not the registry.
            if let Some((_, Ok(Some(ct)))) = published.into_iter().next() {
                match self.last_closed {
                    Some(last) if ct < last => {
                        return Err(FailureKind::Unexpected(format!(
                            "closed timestamp went back from {last:?} to {ct:?} (TC-REP-006)"
                        )));
                    }
                    Some(last) if ct == last => {}
                    _ => {
                        self.last_closed = Some(ct);
                        self.stats.closed_published += 1;
                    }
                }
            }
        }
        // An in-doubt commit is resolved by what the next recovery read finds in its
        // registers: nothing may overwrite them before.
        if self.config.bank || !self.in_doubt.is_empty() {
            return Ok(());
        }
        let seed = mix(self.config.seed ^ self.stats.steps ^ 0x1ea5e);
        let Some(guest) = peers.guest(self.txn_config.clone(), seed) else {
            return Ok(());
        };
        let options = TxnOptions::with_isolation(self.config.isolation);
        let key = self.rng.below(self.config.registers);
        let k = register_key(key);
        let value = self.next_value;
        self.next_value += 1;
        self.clock.begin_step();
        let mut txn = guest.co.begin(options.clone());
        let mut attempt = self.new_attempt(txn.id());
        attempt.ops.push(Op::write(key, value));
        let result = txn
            .put(&k, value.to_be_bytes().to_vec())
            .and_then(|()| txn.commit());
        // The second coordinator goes before anything else runs: its replica may crash again.
        drop(txn);
        drop(guest);
        let info = match result {
            Ok(info) => info,
            Err(TxnError::CommitOutcomeUnknown(_)) => {
                self.in_doubt.push(self.history.len());
                self.record(attempt, Outcome::Info, None);
                self.stats.indeterminate += 1;
                self.needs_reopen = true;
                return Ok(());
            }
            Err(_) => {
                self.record(attempt, Outcome::Fail, None);
                return Ok(());
            }
        };
        if let Some(&earlier) = self.last_commit_ts.get(&key)
            && earlier >= info.commit_ts
        {
            return Err(FailureKind::TimestampOrder {
                key,
                earlier,
                later: info.commit_ts,
            });
        }
        self.last_commit_ts.insert(key, info.commit_ts);
        self.latest.insert(key, value);
        let end = self.tick();
        self.record(attempt, Outcome::Ok, Some(end));
        self.stats.deposed_probes += 1;
        // The same register through the coordinator of the deposed leaseholder, begun after
        // that acknowledgement: served, it would return the value just overwritten.
        self.clock.begin_step();
        let mut txn = self.store()?.co.begin(options);
        let mut attempt = self.new_attempt(txn.id());
        let Ok(read) = txn.get(&k) else {
            self.record(attempt, Outcome::Fail, None);
            self.stats.deposed_reads_refused += 1;
            return Ok(());
        };
        attempt
            .ops
            .push(Op::read_register(key, decode(key, read.as_deref())?));
        if txn.commit().is_ok() {
            let end = self.tick();
            self.record(attempt, Outcome::Ok, Some(end));
        } else {
            self.record(attempt, Outcome::Fail, None);
        }
        self.stats.deposed_reads_served += 1;
        Ok(())
    }

    fn maintain(&mut self) -> Result<(), FailureKind> {
        self.stats.maintenance += 1;
        if let Err(e) = self.store()?.maintain() {
            if !self.fault_active() {
                return Err(FailureKind::Unexpected(format!(
                    "maintenance failed without an injected fault: {e}"
                )));
            }
            self.needs_reopen = true;
        }
        Ok(())
    }

    /// Drops the store and reopens it: a process restart, or a power cut when asked for or
    /// when a fault is armed or has fired. Then verifies the recovered state (module docs).
    fn reopen(&mut self, kind: Reopen) -> Result<(), FailureKind> {
        // Open attempts never reached their commit proposal (commit is synchronous): they are
        // definitely not committed. Dropping their handles runs the coordinator's cleanup
        // against the old store; when that fails, their intents stay behind with PENDING
        // records and are resolved as aborted once expired.
        for c in 0..self.clients.len() {
            if let Some(attempt) = self.clients[c].attempt.take() {
                self.record(attempt, Outcome::Fail, None);
            }
            if self.clients[c].txn.is_some() {
                self.drop_txn(c);
                self.retry_plan(c);
            }
        }
        // Exactly one coordinator may serve a replica; the old one goes with the old store.
        self.store = None;
        // A halt and an unconsumed I/O fault can only be cleared by a power cut. After an I/O
        // error that has fired (it is what asked for the reopen), `io_restart` also allows a
        // process restart, which keeps the unsynced bytes of the failed write: an in-doubt
        // commit can then turn out committed (see `RegisterConfig::io_restart`).
        // AC-REP-001: the node never comes back; the coordinator restarts on another replica,
        // which has every acknowledged write (a majority held each), and the faults follow it.
        let lost_disk = (kind == Reopen::DiskLoss)
            .then(|| self.peers.as_ref().and_then(|p| p.lose_home_disk()))
            .flatten();
        if let Some(disk) = &lost_disk {
            self.fs = Arc::clone(disk);
            self.armed = None;
        }
        let power_cut = match (kind, self.armed) {
            _ if lost_disk.is_some() => false,
            (Reopen::PowerLoss | Reopen::DiskLoss, _) | (_, Some(Armed::Halt)) => true,
            (Reopen::Restart, Some(Armed::Io)) => {
                !(self.config.io_restart && self.needs_reopen && self.rng.below(2) == 0)
            }
            (Reopen::Restart, None) => self.fs.is_halted(),
        };
        if power_cut {
            let mode = CrashMode::ALL[self.rng.index(CrashMode::ALL.len())];
            self.fs.crash(self.rng.next(), mode);
            self.stats.crashes += 1;
        } else if lost_disk.is_none() {
            // An armed `EIO` that never fired (the reopen was asked for by a leader change)
            // must not hit the restart itself.
            self.fs.fail_next_syncs(0);
            self.fs.fail_next_appends(0);
            self.stats.process_restarts += 1;
        }
        self.armed = None;
        self.needs_reopen = false;
        // Downtime: records of transactions interrupted by the reopen expire, so the first
        // reader resolves their intents instead of waiting for them.
        self.clock.advance(LIVENESS * 2);
        self.store_epoch += 1;
        let seed = mix(self.config.seed ^ self.store_epoch);
        let store = Store::open(
            &self.fs,
            &self.clock,
            self.txn_config.clone(),
            seed,
            self.peers.as_ref(),
        )
        .map_err(|e| {
            FailureKind::Recovery(format!(
                "reopen #{} ({}): {e}",
                self.store_epoch,
                if power_cut { "power cut" } else { "restart" }
            ))
        })?;
        // With failover the coordinator, and the disk the faults go to, may have moved.
        self.fs = Arc::clone(&store.disk);
        self.store = Some(store);
        self.verify_recovery()?;
        if let Some(peers) = &self.peers {
            peers.unsteady();
        }
        Ok(())
    }

    /// Reads every register, resolves the in-doubt commit of the epoch and checks durability.
    fn verify_recovery(&mut self) -> Result<(), FailureKind> {
        let mut orphans = Vec::new();
        for (idx, engine) in std::mem::take(&mut self.epoch_attempts) {
            let status = self.orphan_status(&engine)?;
            if let Some(status) = status {
                orphans.push((idx, status));
            }
        }
        let observed = self.read_all()?;
        for idx in std::mem::take(&mut self.in_doubt) {
            let writes = final_writes(&self.history[idx].ops);
            let (visible, missing): (Vec<Key>, Vec<Key>) = writes
                .keys()
                .copied()
                .partition(|k| observed.get(k).copied().flatten() == writes.get(k).copied());
            if visible.is_empty() {
                self.history[idx].outcome = Outcome::Fail;
                self.stats.resolved_aborted += 1;
            } else if missing.is_empty() {
                // Committed: its reads are real observations; it has no acknowledgement time.
                self.history[idx].outcome = Outcome::Ok;
                self.latest.extend(writes);
                self.stats.resolved_committed += 1;
            } else {
                return Err(FailureKind::PartialCommit {
                    txn: self.history[idx].id,
                    visible,
                    missing,
                });
            }
        }
        for (idx, found) in orphans {
            if self.history[idx].outcome == Outcome::Ok {
                return Err(FailureKind::CommittedOrphan {
                    txn: self.history[idx].id,
                    found,
                });
            }
            if found == OrphanStatus::Aborted {
                self.stats.orphans_aborted += 1;
            }
        }
        if self.bank_checked() {
            let found: u64 = (0..self.config.registers)
                .map(|k| balance(observed.get(&k).copied().flatten()))
                .sum();
            if found != self.bank_total() {
                return Err(FailureKind::BankSum {
                    at: "the recovery read",
                    found,
                    expected: self.bank_total(),
                });
            }
        }
        for key in 0..self.config.registers {
            let expected = self.latest.get(&key).copied();
            let found = observed.get(&key).copied().flatten();
            if expected != found {
                return Err(FailureKind::RecoveryMismatch {
                    key,
                    expected,
                    found,
                });
            }
        }
        Ok(())
    }

    /// The status of an attempt of the epoch, as [`Self::read_all`] retrying a retryable
    /// refusal (a leader transfer in progress answers `RGN-3001`) with the peers run in between.
    fn orphan_status(&mut self, engine: &[u8; 16]) -> Result<Option<OrphanStatus>, FailureKind> {
        let mut last_error = String::new();
        for _ in 0..ORPHAN_STATUS_PUMPS {
            match self.store()?.co.orphan_status(engine) {
                Ok(status) => return Ok(status),
                Err(e) if e.is_retryable() => {
                    last_error = e.to_string();
                    if let Some(peers) = &self.peers {
                        peers.pump();
                    }
                }
                Err(e) => {
                    return Err(FailureKind::Recovery(format!(
                        "status of an attempt after reopen: {e}"
                    )));
                }
            }
        }
        Err(FailureKind::Recovery(format!(
            "status of an attempt after reopen: {ORPHAN_STATUS_PUMPS} attempts, last: {last_error}"
        )))
    }

    /// One read-only transaction over all registers, recorded in the history.
    fn read_all(&mut self) -> Result<BTreeMap<Key, Option<Value>>, FailureKind> {
        let options = TxnOptions::with_isolation(self.config.isolation);
        let mut last_error = String::new();
        for _ in 0..READ_ALL_ATTEMPTS {
            // The reopen made many clock readings in this step: without a fresh step the
            // stall tick would expire the reader between its own operations.
            self.clock.begin_step();
            let mut txn = self.store()?.co.begin(options.clone());
            let attempt = self.new_attempt(txn.id());
            let mut ops = Vec::new();
            let mut seen = BTreeMap::new();
            let mut error = None;
            for key in 0..self.config.registers {
                match txn.get(&register_key(key)) {
                    Ok(v) => {
                        let v = decode(key, v.as_deref())?;
                        ops.push(Op::read_register(key, v));
                        seen.insert(key, v);
                    }
                    Err(e) => {
                        error = Some(e);
                        break;
                    }
                }
            }
            if error.is_none() {
                error = txn.commit().err();
            }
            match error {
                None => {
                    let end = self.tick();
                    self.history.push(
                        Txn::new(attempt.id, Outcome::Ok, ops).with_time(attempt.start, Some(end)),
                    );
                    return Ok(seen);
                }
                Some(e) if e.is_retryable() => {
                    last_error = e.to_string();
                    // A lapsed lease is extended by the next tick.
                    if let Some(peers) = self.peers.as_ref().filter(|p| p.leased()) {
                        peers.pump();
                    }
                }
                Some(e) => {
                    return Err(FailureKind::Recovery(format!(
                        "reading the registers after reopen: {e}"
                    )));
                }
            }
        }
        Err(FailureKind::Recovery(format!(
            "reading the registers after reopen: {READ_ALL_ATTEMPTS} attempts, last: {last_error}"
        )))
    }

    // ---- scheduling --------------------------------------------------------------------------

    /// Chooses the client to advance. A client whose next operation would wait for another
    /// client's intent is not runnable: on one thread that wait could only end by expiring the
    /// holder. If every client with work is blocked (a deadlock among clients), either one is
    /// run into the wait anyway — it ends when the stalling clock expires the holder, which
    /// exercises the liveness push of §5.1 — or one rolls back, as a client-side timeout would.
    fn pick_client(&mut self) -> Result<Option<usize>, FailureKind> {
        let can_plan = self.planned < self.config.txns;
        let mut runnable = Vec::new();
        let mut blocked = Vec::new();
        for (i, c) in self.clients.iter().enumerate() {
            if c.plan.is_none() {
                if can_plan {
                    runnable.push(i);
                }
            } else if self.is_blocked(i) {
                blocked.push(i);
            } else {
                runnable.push(i);
            }
        }
        if !runnable.is_empty() {
            return Ok(Some(runnable[self.rng.index(runnable.len())]));
        }
        if blocked.is_empty() {
            return Ok(None);
        }
        let c = blocked[self.rng.index(blocked.len())];
        if self.rng.below(2) == 0 {
            self.stats.forced_waits += 1;
            return Ok(Some(c));
        }
        self.stats.client_rollbacks += 1;
        if let Some(attempt) = self.clients[c].attempt.take() {
            self.record(attempt, Outcome::Fail, None);
        }
        if let Some(txn) = self.clients[c].txn.as_mut()
            && let Err(e) = txn.rollback()
        {
            self.storage_error(&e)?;
        }
        self.drop_txn(c);
        self.retry_plan(c);
        Ok(None)
    }

    /// Whether client `i`'s next operation would wait (conservatively): another client's open
    /// transaction may hold an intent on the register and does not have a lower priority (a
    /// strictly higher-priority reader pushes the holder's timestamp, a writer aborts it, §5.1).
    fn is_blocked(&self, i: usize) -> bool {
        let c = &self.clients[i];
        let (Some(plan), Some(txn), Some(attempt)) = (&c.plan, &c.txn, &c.attempt) else {
            return false;
        };
        let Some(step) = plan.steps.get(attempt.next) else {
            return false; // commit never waits in a single range
        };
        let key = step.key();
        let mine = txn.priority();
        self.clients.iter().enumerate().any(|(j, o)| {
            j != i && o.held.contains(&key) && o.txn.as_ref().is_some_and(|t| t.priority() >= mine)
        })
    }

    // ---- client actions ----------------------------------------------------------------------

    fn advance(&mut self, c: usize) -> Result<(), FailureKind> {
        if self.clients[c].plan.is_none() {
            let plan = self.new_plan();
            self.clients[c].plan = Some(plan);
            self.planned += 1;
        }
        if self.clients[c].txn.is_none() {
            let timeout = self.clients[c].plan.as_ref().and_then(|p| p.timeout);
            let options = TxnOptions {
                timeout,
                ..TxnOptions::with_isolation(self.config.isolation)
            };
            let mut txn = self.store()?.co.begin(options);
            // Buffered writes (ADR-056) against writes sent at once, in one history.
            if self.planned.is_multiple_of(2) {
                txn.buffer_writes();
            }
            let attempt = self.new_attempt(txn.id());
            let client = &mut self.clients[c];
            client.txn = Some(txn);
            client.attempt = Some(attempt);
            return Ok(());
        }
        let next = {
            let client = &self.clients[c];
            let (Some(plan), Some(attempt)) = (&client.plan, &client.attempt) else {
                return Err(FailureKind::Unexpected("client without attempt".into()));
            };
            plan.steps.get(attempt.next).copied()
        };
        match next {
            Some(step) => self.execute(c, step),
            None => self.commit(c),
        }
    }

    fn new_plan(&mut self) -> Plan {
        if self.config.bank {
            return self.new_bank_plan();
        }
        let n = 1 + self.rng.below(4);
        let steps = (0..n)
            .map(|_| {
                let key = self.rng.below(self.config.registers);
                if self.rng.below(2) == 0 {
                    Step::Read(key)
                } else {
                    Step::Write(key)
                }
            })
            .collect();
        let timeout = (self.config.faults && self.rng.chance(40))
            .then(|| Duration::from_micros(300 + self.rng.below(3000)));
        Plan {
            steps,
            attempts: 0,
            timeout,
        }
    }

    /// Bank variant: a read of every account (one plan in four), else a transfer of 1 to 10
    /// between two different accounts.
    fn new_bank_plan(&mut self) -> Plan {
        let accounts = self.config.registers;
        let steps = if accounts < 2 || self.rng.below(4) == 0 {
            (0..accounts).map(Step::Read).collect()
        } else {
            let from = self.rng.below(accounts);
            let to = (from + 1 + self.rng.below(accounts - 1)) % accounts;
            let amount = i64::try_from(1 + self.rng.below(10)).unwrap_or(1);
            vec![
                Step::Read(from),
                Step::Read(to),
                Step::Add(from, -amount),
                Step::Add(to, amount),
            ]
        };
        let timeout = (self.config.faults && self.rng.chance(40))
            .then(|| Duration::from_micros(300 + self.rng.below(3000)));
        Plan {
            steps,
            attempts: 0,
            timeout,
        }
    }

    /// The sum every account must hold together (bank variant).
    fn bank_total(&self) -> u64 {
        BANK_INITIAL * self.config.registers
    }

    /// Whether the bank sum is an invariant at this run's isolation level (config docs).
    fn bank_checked(&self) -> bool {
        self.config.bank && self.config.isolation != Isolation::ReadCommitted
    }

    fn execute(&mut self, c: usize, step: Step) -> Result<(), FailureKind> {
        let key = step.key();
        let k = register_key(key);
        let value = match step {
            Step::Read(_) => None,
            Step::Write(_) => {
                let v = self.next_value;
                self.next_value += 1;
                Some(v)
            }
            Step::Add(_, delta) => {
                let read = self.clients[c]
                    .attempt
                    .as_ref()
                    .and_then(|a| a.seen.get(&key).copied())
                    .ok_or_else(|| FailureKind::Unexpected("transfer before its read".into()))?;
                let new = balance(read)
                    .checked_add_signed(delta)
                    .filter(|b| *b <= 0xFFFF_FFFF)
                    .ok_or_else(|| FailureKind::Unexpected("balance out of range".into()))?;
                // A unique write id above the balance keeps the values unique for the checker.
                let v = (self.next_value << 32) | new;
                self.next_value += 1;
                Some(v)
            }
        };
        let client = &mut self.clients[c];
        let (Some(txn), Some(attempt)) = (client.txn.as_mut(), client.attempt.as_mut()) else {
            return Err(FailureKind::Unexpected("client without transaction".into()));
        };
        let result = match value {
            None => match txn.get(&k) {
                Ok(read) => {
                    let read = decode(key, read.as_deref())?;
                    attempt.ops.push(Op::read_register(key, read));
                    attempt.seen.insert(key, read);
                    Ok(())
                }
                Err(e) => Err(e),
            },
            Some(v) => {
                // Recorded before the call: if it fails, the attempt is a Fail with this write,
                // which no committed read may ever observe.
                attempt.ops.push(Op::write(key, v));
                client.held.insert(key);
                txn.put(&k, v.to_be_bytes().to_vec())
            }
        };
        match result {
            Ok(()) => {
                attempt.next += 1;
                Ok(())
            }
            Err(e) => self.on_error(c, &e, false),
        }
    }

    fn commit(&mut self, c: usize) -> Result<(), FailureKind> {
        let result = match self.clients[c].txn.as_mut() {
            Some(txn) => txn.commit(),
            None => return Err(FailureKind::Unexpected("commit without transaction".into())),
        };
        let info = match result {
            Ok(info) => info,
            Err(e) => return self.on_error(c, &e, true),
        };
        let Some(attempt) = self.clients[c].attempt.take() else {
            return Err(FailureKind::Unexpected("commit without attempt".into()));
        };
        let reads_every_account = self.clients[c].plan.as_ref().is_some_and(|p| {
            p.steps.iter().all(|s| matches!(s, Step::Read(_)))
                && attempt.seen.len() as u64 == self.config.registers
        });
        if self.bank_checked() && reads_every_account {
            let found: u64 = attempt.seen.values().map(|v| balance(*v)).sum();
            if found != self.bank_total() {
                return Err(FailureKind::BankSum {
                    at: "a committed read of every account",
                    found,
                    expected: self.bank_total(),
                });
            }
        }
        for (key, value) in final_writes(&attempt.ops) {
            if let Some(&earlier) = self.last_commit_ts.get(&key)
                && earlier >= info.commit_ts
            {
                return Err(FailureKind::TimestampOrder {
                    key,
                    earlier,
                    later: info.commit_ts,
                });
            }
            self.last_commit_ts.insert(key, info.commit_ts);
            self.latest.insert(key, value);
        }
        let end = self.tick();
        self.record(attempt, Outcome::Ok, Some(end));
        self.stats.committed += 1;
        self.drop_txn(c);
        self.clients[c].plan = None;
        Ok(())
    }

    /// Handles a failed operation or commit of client `c` (module docs, "Recording", "Retries").
    fn on_error(&mut self, c: usize, err: &TxnError, in_commit: bool) -> Result<(), FailureKind> {
        let attempt = self.clients[c].attempt.take();
        if in_commit && matches!(err, TxnError::CommitOutcomeUnknown(_)) {
            self.storage_error(err)?;
            if let Some(attempt) = attempt {
                self.in_doubt.push(self.history.len());
                self.record(attempt, Outcome::Info, None);
            }
            self.stats.indeterminate += 1;
            self.drop_txn(c);
            self.clients[c].plan = None;
            self.needs_reopen = true;
            return Ok(());
        }
        if let Some(attempt) = attempt {
            self.record(attempt, Outcome::Fail, None);
        }
        match err {
            TxnError::Mvcc(_) | TxnError::Replica(_) | TxnError::CommitOutcomeUnknown(_) => {
                self.storage_error(err)?;
                self.needs_reopen = true;
                self.drop_txn(c);
                self.retry_plan(c);
            }
            TxnError::Conflict(_) => {
                self.stats.conflict_restarts += 1;
                let restarted = self.clients[c]
                    .txn
                    .as_mut()
                    .and_then(|t| t.restart().is_ok().then(|| t.id()));
                if let Some(engine) = restarted {
                    let attempt = self.new_attempt(engine);
                    self.clients[c].attempt = Some(attempt);
                    self.count_attempt(c);
                } else {
                    self.drop_txn(c);
                    self.retry_plan(c);
                }
            }
            TxnError::Aborted { reason } => {
                if *reason == AbortReason::TimeoutPushed {
                    self.stats.expired += 1;
                }
                self.drop_txn(c);
                if reason.retryable() {
                    self.retry_plan(c);
                } else {
                    self.clients[c].plan = None;
                }
            }
            TxnError::Deadlock | TxnError::WriteTooOld { .. } => {
                self.drop_txn(c);
                self.retry_plan(c);
            }
            TxnError::Timeout { .. } => {
                self.stats.timeouts += 1;
                self.drop_txn(c);
                self.clients[c].plan = None;
            }
            other => {
                return Err(FailureKind::Unexpected(format!(
                    "client {c}: {other} (code {})",
                    other.code().code()
                )));
            }
        }
        Ok(())
    }

    /// Accepts a storage error only while an injected fault explains it.
    fn storage_error(&self, err: &TxnError) -> Result<(), FailureKind> {
        // Under leases a refusal needs no fault (module docs, "Deposed leader probe").
        let lease_lapsed =
            self.config.leases && matches!(err, TxnError::Replica(ReplicaError::NotLeader { .. }));
        if self.fault_active() || lease_lapsed {
            Ok(())
        } else {
            Err(FailureKind::Unexpected(format!(
                "storage error without an injected fault: {err}"
            )))
        }
    }

    fn drop_txn(&mut self, c: usize) {
        let client = &mut self.clients[c];
        client.txn = None;
        client.attempt = None;
        client.held.clear();
    }

    /// Counts one more attempt of `c`'s plan; abandons it at the limit.
    fn count_attempt(&mut self, c: usize) {
        let client = &mut self.clients[c];
        let Some(plan) = client.plan.as_mut() else {
            return;
        };
        plan.attempts += 1;
        if plan.attempts >= MAX_ATTEMPTS {
            self.stats.abandoned += 1;
            client.plan = None;
            client.txn = None;
            client.attempt = None;
            client.held.clear();
        }
    }

    /// The plan of `c` runs again in a new transaction (the next step begins it).
    fn retry_plan(&mut self, c: usize) {
        self.count_attempt(c);
    }

    fn record(&mut self, attempt: Attempt, outcome: Outcome, end: Option<u64>) {
        if outcome == Outcome::Fail {
            self.stats.failed += 1;
        }
        self.epoch_attempts
            .push((self.history.len(), attempt.engine));
        self.history
            .push(Txn::new(attempt.id, outcome, attempt.ops).with_time(attempt.start, end));
    }
}

/// Decodes a register value (8 bytes, big-endian).
fn decode(key: Key, bytes: Option<&[u8]>) -> Result<Option<Value>, FailureKind> {
    match bytes {
        None => Ok(None),
        Some(b) => <[u8; 8]>::try_from(b)
            .map(|a| Some(Value::from_be_bytes(a)))
            .map_err(|_| {
                FailureKind::Unexpected(format!("register {key} holds a {}-byte value", b.len()))
            }),
    }
}

/// The last value each register was written with by `ops`.
fn final_writes(ops: &[Op]) -> BTreeMap<Key, Value> {
    ops.iter()
        .filter_map(|op| match *op {
            Op::Write { key, value } => Some((key, value)),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_writes_keeps_last_write_per_register() {
        let ops = [
            Op::write(1, 10),
            Op::read_register(1, Some(10)),
            Op::write(2, 20),
            Op::write(1, 11),
        ];
        let w = final_writes(&ops);
        assert_eq!(w.get(&1), Some(&11));
        assert_eq!(w.get(&2), Some(&20));
        assert_eq!(w.len(), 2);
    }

    #[test]
    fn decode_rejects_malformed_values() {
        assert_eq!(decode(0, None).ok(), Some(None));
        assert_eq!(decode(0, Some(&7u64.to_be_bytes())).ok(), Some(Some(7)));
        assert!(decode(0, Some(&[1, 2, 3])).is_err());
    }

    #[test]
    fn failure_display_names_seed_and_reproduction() {
        let f = Failure {
            config: RegisterConfig::new(0xABC, Isolation::Snapshot, true),
            kind: FailureKind::Unexpected("boom".into()),
        };
        let s = f.to_string();
        assert!(s.contains("seed 0xabc"), "{s}");
        assert!(
            s.contains("--workload rw-register-faults --isolation snapshot --seed 0xabc"),
            "{s}"
        );
    }
}
