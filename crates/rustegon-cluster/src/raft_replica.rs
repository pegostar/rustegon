// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The Raft replica: [`rustegon_mvcc::Replica`] over a range's Raft group (replication.md §2
//! "Raft groups over raft-rs", §3; FR-REP-001, FR-CON-004).
//!
//! A [`RaftStore`] holds the node's engine, its [`RaftDriver`] and the applied state of every
//! range the node has a replica of. It has no thread of its own: whoever has work for it —
//! a proposer, the transport delivering a peer's message, the ticker — takes its lock, feeds
//! the driver and runs passes until no group has anything left to do. Committed entries are
//! applied to the engine inside the pass ([`apply_committed`]); messages leave through the
//! [`Transport`].
//!
//! **Proposals.** [`RaftStore::start`] proposes a command on the leader and returns a
//! [`Ticket`] naming the log position it was appended at. The command is acknowledged when
//! the entry applied at that index has the ticket's term: it was then durable on a majority
//! (FR-CON-004) and is applied here. An entry of another term at that index, or a log that no
//! longer reaches that index after a term change, means a leader change dropped the command:
//! [`ReplicaError::NotLeader`]. Only the first case proves it was never applied; a cut-off
//! entry may survive on another replica and commit under a later leader, so the transaction
//! layer treats either as an unknown outcome (PD-611). A refusal before the append is
//! [`ReplicaError::Unproposed`] at the [`Replica`] boundary (`RaftReplica::propose`, PD-610),
//! retryable. [`RaftStore::wait`] blocks for that outcome; it returns because a
//! leader without a quorum steps down (check-quorum), which needs the ticker ([`run_ticker`]) to
//! keep running, and only once the node hears of a later term: [`RaftStore::wait_until`] bounds
//! it by a deadline (outcome unknown past it), for a leader cut off for good.
//!
//! **Failures.** An entry that cannot be applied poisons its range (the Raft group believes
//! it applied; a reopen hands it out again from the engine's applied state). A poisoned
//! follower asks its leader for a snapshot (raft-rs `request_snapshot`, replication.md §6
//! "Delivery") and is healthy again once it installed it: the snapshot replaces the range's
//! whole state at or past the commit index, so it covers every entry skipped meanwhile. A
//! poisoned leader first hands its leadership to the voter closest to its log, then asks in
//! turn (PD-310 (b); a group of one voter stays poisoned until the node reopens it). A
//! snapshot that fails to install closes that range's group only: its half of the pass is not
//! written and the store opens the group again from the log and the engine at once
//! (`RaftStore::reopen_closed`, PD-310 (c)). Any other error of a pass poisons the whole
//! store (see the driver): the node reopens it.
//!
//! **Snapshots** (replication.md §6, [`crate::raft_snapshot`]). A leader whose follower needs
//! entries it purged sends the range's state at its applied index; the follower installs it
//! inside the pass, before the batch that restarts its log after the snapshot is written. A
//! proposal waiting on this node at an index the snapshot covers learns that its outcome is
//! unknown (`RGN-3002`, not retried for the caller): the snapshot tells nothing about the entry
//! at that index. The transport tells the leader what became of each snapshot it carried
//! ([`RaftStore::report_snapshot`]). A snapshot holds the key spans of its range only.
//!
//! **Several ranges** (replication.md §2 "Static multi-range placement"). A store holds one
//! replica of every range of the pre-split ([`RaftStore::open_range_with`], one
//! [`RangeDescriptor`] each; [`RaftStore::open_range`] opens the single range of a store that
//! is not split). The ranges share the log store. They are spread over a fixed number of
//! **raft workers** ([`RaftStore::with_workers`], `raft.workers`; replication.md §2 "Raft
//! workers", PD-420), each with its own driver, lock and ready loop: one pass of a worker
//! writes the entries of every ready group of that worker with one sync, and applies each
//! group's committed entries in its own log order; ranges of different workers never wait for
//! each other's lock. Everything a safety rule below reads is per range (applied state,
//! waiters, purge tracking, poison, leadership, fence, lease, closed timestamp) and lives
//! under the lock of the range's worker, so the rules hold per worker as they held under one
//! lock; nothing in them relates two ranges. A command is proposed to the range that holds
//! all its keys ([`RaftStore::route`]); [`RaftStore::start`] refuses a command with a key of
//! another range before anything is logged, because a key applied by the wrong range would
//! be left out of that range's snapshots and wiped by a snapshot of the range that owns it.
//!
//! **Log purge** (replication.md §2 "Purge", TC-REP-007). Every applied entry is remembered
//! with the engine seqno of its batch until a flush makes it durable in SSTs (the engine has
//! no WAL: only flushed effects survive a crash). After every round of passes each range asks
//! its group to purge up to [`rustegon_raft::truncation_index`] of that durable index, which
//! as leader also keeps what followers within `log_retention_entries` still need; the purge
//! rides with the group's next batch. The rule is checked again on every request
//! ([`RaftStore::purge_violations`]), and an open refuses a log purged past the engine.
//!
//! **Leases** (replication.md §4, [`crate::lease`]; a store opened with
//! [`RaftStore::with_leases`]). One replica per range, the holder of the last lease in the
//! range's log, serves its reads and evaluates its writes; the others answer `RGN-3001`. The
//! safety argument, in the order the code relies on it:
//!
//! 1. *Only the holder's commands follow a lease entry.* [`RaftStore::start`] refuses a
//!    command on a replica whose applied lease names another replica or that gave its lease
//!    away. Lease entries are proposed by a leader with its own term applied, whose applied
//!    lease is the last of its log (earlier leaders' entries are applied, later ones are its
//!    own, one lease proposal at a time). So every command between a lease entry and the next
//!    was proposed by that lease's holder, and a holder's applied state holds every
//!    acknowledged write: those before its lease are applied before it, the others are its own.
//! 2. *Leases of different holders do not overlap in time.* A holder uses its lease only while
//!    `max(HLC, read timestamp) + max_clock_offset < expiration`; another replica proposes a
//!    lease for itself only once its physical clock and its HLC passed that expiration (the
//!    physical clock so that timestamps merged into the HLC cannot bring the take-over
//!    forward). With clocks within the bound, the old holder stopped before the new lease was
//!    proposed. A transfer is the one case where the new lease starts inside the old one: the
//!    old holder stops serving, for good, before it proposes it.
//! 3. *No write lands below a served read, whatever the clocks.* A holder serves no read at or
//!    above its expiration; a take-over starts at or above it, a transfer above every read
//!    timestamp the old holder served; the new holder's timestamp cache starts at the lease
//!    start ([`Replica::fence`], [`Replica::read_fence`]).
//!
//! After a restart a holder's commit index may trail what it acknowledged, so a replica serves
//! only once it led with its own term applied ([`RaftStore::leads_applied`]).
//!
//! **Epoch leases** (ADR-045; a store with [`RaftStore::with_liveness`]). Every range but the
//! one holding the liveness records runs v2 leases bound to the holder's liveness epoch
//! instead of an expiration: in rules 2 and 3 above, "expiration" reads as the bound
//! `RaftStore::lease_until` gives. At the holder it is its own record's expiration while it
//! holds the epoch ([`NodeLiveness::own_lease_until`]); another replica takes the lease over
//! only once the epoch ended and both its clocks passed the bound of
//! [`NodeLiveness::epoch_lease`], which is at or above every expiration the holder ever used
//! under that epoch; so rule 2 (no overlap, clocks within the bound) and rule 3 (the new start
//! is above every served read) hold as they do for v1. Before an epoch ends the leader asks
//! for its increment ([`RaftStore::take_epoch_increments`]) or, while the holder is live,
//! hands it the leadership. A holder whose record is about to expire extends with a v1 lease
//! through the range's own log and converts back later (ADR-045 point 7).
//!
//! **Closed timestamps** (replication.md §5, [`crate::closed_ts`], TC-REP-006). The holder
//! publishes a closed timestamp `ct` as a command ([`RaftStore::start_closed`]): no write at or
//! below `ct` is applied after it, on any replica, under any later lease. Why, given leases:
//!
//! 4. *The holder's own writes.* `ct` comes from `RangeEvaluator::closed_bound` (`rustegon-txn`
//!    `range/closed.rs`, PD-578 (a)): under the range latch every later write lands above it,
//!    and it stays below every intent the range holds, whoever coordinates it, so every commit
//!    at or below it is applied before (its entry precedes the `ct` entry). It is published only
//!    for the descriptor generation it was computed for ([`RaftStore::start_closed_at`]).
//! 5. *Later holders' writes.* `ct` is published only by the holder, while it leads with its
//!    own term applied, below its lease's expiration, and above the last `ct` it applied or
//!    proposed. A take-over starts at or above that expiration; a transfer starts above the
//!    old holder's HLC, which is above any `ct` it published (it publishes none after it gave
//!    the lease away). A new holder's writes land above its lease start (timestamp cache), and
//!    so do its commits (`rustegon-txn` refuses to commit a transaction whose commit timestamp
//!    is not above the start of the lease it commits under). So `ct` entries increase along
//!    the log, and every write after one is above it.
//!
//! Every replica checks the promise as it applies (versions at or below the last applied `ct`,
//! a `ct` not above the previous one: [`RaftStore::closed_violations`], a bug if not 0).

use std::{
    collections::{BTreeMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::{
    GcThreshold, Hlc, MvccError, ProposerView, QueuedClosed, RangeAppliedState, Replica,
    ReplicaCommand, ReplicaError, Timestamp,
    key::LOCAL_PREFIX,
    replica::{LOCAL_RANGE_ID_MARKER, read_applied_state},
};
use rustegon_raft::{
    LogBatch, SnapshotData, SnapshotSource, SnapshotStatus,
    driver::{RaftDriver, Sink},
    group::{
        Change, Committed, GroupError, GroupOptions, Membership, PeerMessage, RaftGroup, SharedLog,
    },
};
use rustegon_sim_api::{Clock, File, FileSystem, Rng, fault_point};
use rustegon_storage::{CorruptSpan, LsmEngine, SeqNo, ingest::MemFile};
use tracing::{debug, error, info};

use crate::{
    closed_ts, gc_floor,
    lease::{Lease, LeaseOptions, LeaseTerm, read_lease},
    lease_balance::{self, RangeLeases},
    liveness::{EpochLeaseState, NodeLiveness, holds_liveness},
    meta1,
    raft_apply::{apply_committed, read_membership},
    raft_snapshot,
    range_desc::{self, RangeDescriptor, Span},
    range_split::{self, Trigger},
    replica_tombstone,
    replication_lag::{FollowerLag, LagHistory},
    staging::SpillTo,
};

mod admin;
mod applied;
mod replicas;
pub use admin::{PumpWaiter, Waiter};

/// Where a store sends Raft messages for other nodes. Called with a worker locked: an
/// implementation queues the message and returns; it never calls back into the store.
pub trait Transport: Send + Sync {
    /// A message of range `range_id` for the replica `message.to()`.
    fn send(&self, range_id: u64, message: PeerMessage);
}

/// How a range's replica is opened on a store.
#[derive(Debug, Clone)]
pub struct RangeOptions {
    /// The range (= Raft group id).
    pub range_id: u64,
    /// This node's replica id in the group.
    pub replica_id: u64,
    /// The group's first configuration, used until the engine holds a later one.
    pub bootstrap: Membership,
    /// Ticks without a leader's message before an election.
    pub election_ticks: usize,
    /// Ticks between a leader's heartbeats.
    pub heartbeat_ticks: usize,
    /// Width of the random part of the election timeout, in ticks (1 = none; simulation).
    pub election_jitter_ticks: usize,
    /// Entries kept as leader for a lagging follower before it gets a snapshot instead
    /// (`raft.log_retention_entries`, replication.md §2 "Purge").
    pub log_retention_entries: u64,
}

/// A proposal in flight: the log position its command was appended at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    range_id: u64,
    index: u64,
    term: u64,
}

impl Ticket {
    /// The log index the command was appended at.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.index
    }
}

/// What a proposer waiting at an index learns.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// Nothing applied at the index yet.
    Pending,
    /// The applied state right after the index.
    Applied(RangeAppliedState),
    /// A snapshot replaced the entries up to and past the index: the outcome is unknown.
    Covered,
}

struct Range {
    state: RangeAppliedState,
    /// For each index a proposer waits on, what it learns (see [`Slot`]).
    waiting: BTreeMap<u64, Slot>,
    poisoned: bool,
    /// Applied entries not yet known to be flushed: `(index, engine seqno of its batch)`, in
    /// log order.
    unflushed: VecDeque<(u64, SeqNo)>,
    /// The highest index whose effects are applied and flushed to SSTs (module docs).
    durable: u64,
    /// See [`RangeOptions::log_retention_entries`].
    retention: u64,
    /// How the range was opened: a group closed by a failed snapshot install is opened again
    /// the same way ([`RaftStore::reopen_closed`]).
    options: RangeOptions,
    /// A snapshot failed to install: the driver closed the group, the store reopens it.
    closed: bool,
    /// The keys the range owns: the keys its commands may write and its snapshots hold.
    descriptor: RangeDescriptor,
    /// Where `max_ts` moved, for the time lag of the followers (replication.md §7).
    lag: LagHistory,
    /// The lease in force as of the applied state (module docs, "Leases").
    lease: Option<Lease>,
    /// This replica's lease proposal in flight: no other is made until its fate is known.
    lease_pending: Option<Ticket>,
    /// The log index at which this replica proposed to transfer its lease away: it uses its
    /// lease no more, whatever becomes of that entry, until a lease applied at or past it.
    relinquished: Option<u64>,
    /// The closed timestamp as of the applied state, and an index at or after the entry that
    /// published it (module docs, "Closed timestamps").
    closed_ts: Option<(Timestamp, u64)>,
    /// The largest closed timestamp this replica proposed: the next one must exceed it.
    closed_ts_proposed: Timestamp,
    /// The range's replicated GC floor (ADR-048 point 1, `gc_floor` module): shared with the
    /// store's registry ([`RaftStore::gc_floor`]), so this range's readers check it.
    floor: Arc<GcThreshold>,
    /// Write floor a merge carried over (PD-582): the larger of the two ranges' closed
    /// timestamps (`ctR` below), while the applied one is the smaller. In memory only, which is
    /// safe because `ctR` is also below the merge command's own timestamp, which is persisted:
    /// 1. the merge proposer applied every entry of the right range up to its freeze
    ///    (`merge_ranges` waits for it), `ctR`'s publishing entry among them, whose `ts` is at
    ///    or above `ctR` (`start_closed_at` refuses a closed timestamp above the HLC); applying
    ///    it raised the proposer's HLC above it (`merge_hlc`), and `propose_trigger` stamps the
    ///    merge with `hlc.now().max(max_ts)`, so the merge's `ts >= ctR`;
    /// 2. every replica that applies the merge persists `max_ts >= ts` in the merged range's
    ///    applied state, in the merge's engine batch;
    /// 3. after a restart (or a reopen in another process) `open_range_with` merges that
    ///    applied state into the HLC (`merge_hlc`) before `EmbeddedDb` builds the coordinator,
    ///    whose evaluators start their timestamp caches at `hlc.now()` (`RangeEvaluator::new`):
    ///    every write evaluated afterwards, under the same lease or not, lands above `ctR`;
    ///    within one process the evaluator's cache never goes down (`DynamicRouter` raises an
    ///    absorbing evaluator to `hlc.now()` at the merge, and this floor raised it at every
    ///    fence since);
    /// 4. a replica that takes the lease later starts it above the old holder's HLC (transfer)
    ///    or at its expiration (take-over), both above the merge's `ts`; a snapshot of the
    ///    merged range carries the same applied state and merges it into the HLC on install.
    merge_floor: Timestamp,
    /// The range applied a freeze for a merge into this left range: it takes no command but
    /// lease renewals and serves no read until the merge destroys it (module docs, "Splits
    /// and merges").
    frozen: Option<u64>,
    /// This replica's split, freeze or merge proposal in flight: no other is made until its
    /// fate is known (a second one would be built on a state the first changes).
    trigger_pending: Option<Ticket>,
    /// Created for a leader's message before the store knew the range (PD-670): it holds no
    /// keys and is in no registry until its first snapshot installs (`replicas` module).
    uninit: bool,
    /// Ticks since this replica last stepped a leader's message (append, heartbeat,
    /// snapshot): replica GC collects only quiet replicas (`replicas` module, PD-700).
    quiet: u64,
    /// The applied index last put in an applied report to the other voters (`applied` module).
    reported: u64,
    /// The largest applied index each other node reported for this range (`applied` module).
    peer_applied: BTreeMap<u64, u64>,
}

/// What a range's reads check without the store lock ([`RaftStore::read_fence`]).
#[derive(Debug, Clone, Copy, Default)]
struct Serving {
    /// Wall time of the expiration of the lease this replica serves under; 0 = it serves
    /// nothing.
    until: u64,
    /// The start of that lease.
    start: Timestamp,
    /// The largest read timestamp served so far, under any lease: a transferred lease starts
    /// above it.
    served: Timestamp,
}

fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

impl Range {
    /// Whether this replica is the holder of the applied lease and did not give it away.
    fn holds_lease(&self) -> bool {
        self.relinquished.is_none()
            && self
                .lease
                .is_some_and(|l| l.holder == self.options.replica_id)
    }

    /// Takes the lease and the closed timestamp from the engine after the applied state moved
    /// without applying entries one by one (open, snapshot install, reopen): the engine names
    /// those in force at `state`.
    fn reload_lease(&mut self, engine: &LsmEngine, state: &RangeAppliedState) {
        match read_lease(engine, state.range_id) {
            Ok(lease) => self.lease = lease,
            Err(e) => {
                error!(range_id = state.range_id, error = %e, "reading the range lease failed");
                self.poisoned = true;
            }
        }
        // The entry that published it is at or below the applied index.
        match closed_ts::read_closed(engine, state.range_id) {
            Ok(closed) => self.closed_ts = closed.map(|ts| (ts, state.applied_index)),
            Err(e) => {
                error!(range_id = state.range_id, error = %e, "reading the closed timestamp failed");
                self.poisoned = true;
            }
        }
        // The floor as of `state` (ADR-048). After a snapshot install it is raised only once
        // the snapshot's keys are written; harmless, because only a leaseholder serves reads
        // and a snapshot is only ever installed on a follower.
        match gc_floor::read_floor(engine, state.range_id) {
            Ok(Some(floor)) => {
                self.floor.advance(floor);
            }
            Ok(None) => {}
            Err(e) => {
                error!(range_id = state.range_id, error = %e, "reading the GC floor failed");
                self.poisoned = true;
            }
        }
        // The state now tells whether the transfer entry took effect.
        if self.relinquished.is_some_and(|i| state.applied_index >= i) {
            self.relinquished = None;
        }
        // The last trigger applied tells whether the range is frozen for a merge; a range
        // marked for a snapshot (a merge it could not take over its neighbour's data for)
        // serves nothing until one replaced its state (`range_split`).
        match range_split::read_trigger(engine, state.range_id) {
            Ok(trigger) => {
                self.frozen = match trigger {
                    Some(Trigger::Freeze { left }) => Some(left),
                    _ => None,
                };
            }
            Err(e) => {
                error!(range_id = state.range_id, error = %e, "reading the range trigger failed");
                self.poisoned = true;
            }
        }
        match range_split::needs_snapshot(engine, state.range_id) {
            Ok(false) => {}
            Ok(true) => {
                info!(
                    range_id = state.range_id,
                    "range waits for a snapshot after a merge"
                );
                self.poisoned = true;
            }
            Err(e) => {
                error!(range_id = state.range_id, error = %e, "reading the range marker failed");
                self.poisoned = true;
            }
        }
    }

    /// What a waiting proposer learns once the range holds `state` without having applied the
    /// entries up to it one by one (a snapshot): the outcome at the snapshot index itself is
    /// known (the term decides), below it unknown.
    fn cover_waiters(&mut self, state: RangeAppliedState) {
        for (&index, slot) in self.waiting.range_mut(..=state.applied_index) {
            if matches!(slot, Slot::Pending) {
                *slot = if index == state.applied_index {
                    Slot::Applied(state)
                } else {
                    Slot::Covered
                };
            }
        }
    }
}

/// One raft worker (replication.md §2 "Raft workers", PD-420): a fixed shard of the store's
/// ranges with its own driver, lock and ready loop. Workers share the engine and the log store
/// and nothing else, so a worker held up by a slow pass (a snapshot generated to or installed
/// from a slow disk, a slow apply) does not hold up the ranges of another.
struct Worker {
    inner: Mutex<Inner>,
    /// Signalled after every round of passes of this worker: its ranges' applied states and
    /// waiters may have changed.
    progressed: Condvar,
}

/// The worker of `range_id` among `workers`: a pure function of the two, so a range lands on
/// the same worker at every open with the same `raft.workers` (nothing about workers is
/// persisted, so another count merely reshuffles the shards). Range ids of a pre-split are
/// consecutive, so the modulo spreads them evenly.
fn worker_index(range_id: u64, workers: usize) -> usize {
    let n = u64::try_from(workers.max(1)).unwrap_or(1);
    usize::try_from(range_id % n).unwrap_or(0)
}

struct Inner {
    /// Index of the worker this state belongs to (its condition variable).
    worker: usize,
    driver: RaftDriver,
    ranges: BTreeMap<u64, Range>,
    /// A pass failed: the store must be reopened.
    failed: bool,
    /// Snapshots installed since the store was created.
    snapshots_installed: u64,
    /// Purges refused because they broke the truncation rule (TC-REP-007; a bug if not 0).
    purge_violations: u64,
    /// Broken closed-timestamp promises seen while applying (TC-REP-006; a bug if not 0).
    closed_violations: u64,
    /// Snapshot data lent by the transport for the step in progress, by range
    /// ([`RaftStore::step_staged`]).
    staged: BTreeMap<u64, Staged>,
    /// What applied splits, merges and snapshots left to do once the passes are over (a
    /// group cannot be opened or closed inside a pass); `admin` module.
    actions: Vec<admin::Action>,
}

/// The data of a snapshot whose message was stepped without it: the receiver's staging file
/// (PD-296).
struct Staged {
    index: u64,
    term: u64,
    data: Arc<dyn File>,
}

/// Where a leader generates the snapshots larger than `threshold` (PD-296, leader side;
/// [`RaftStore::set_snapshot_staging`]): encrypted staging files under `dir`, as the receiver
/// stages them ([`crate::staging`]).
#[derive(Clone)]
pub struct SnapshotStaging {
    /// The node's file system.
    pub fs: Arc<dyn FileSystem>,
    /// Draws each staging file's ephemeral key.
    pub rng: Arc<dyn Rng>,
    /// Directory of the staging files (it must exist; files are named `out-*.snap`).
    pub dir: PathBuf,
    /// Snapshot size above which a generation moves from memory to a staging file.
    pub threshold: u64,
}

impl std::fmt::Debug for SnapshotStaging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnapshotStaging")
            .field("dir", &self.dir)
            .field("threshold", &self.threshold)
            .finish_non_exhaustive()
    }
}

/// First bytes of the `data` of a snapshot message whose payload stayed in a staging file on
/// this node. A v1 payload starts with its version (1), so the two never meet; the token never
/// leaves the node (the transport sends the file instead, [`RaftStore::take_staged_snapshot`]).
const STAGED_TOKEN: [u8; 8] = *b"\xffstaged\x00";

fn staged_token(serial: u64) -> Vec<u8> {
    let mut token = STAGED_TOKEN.to_vec();
    token.extend(serial.to_be_bytes());
    token
}

fn parse_staged_token(data: &[u8]) -> Option<u64> {
    let serial = data.strip_prefix(&STAGED_TOKEN)?;
    Some(u64::from_be_bytes(serial.try_into().ok()?))
}

/// A generated snapshot waiting for the transport: `(serial, payload)`.
type Outgoing = (u64, Arc<dyn File>);

/// Runs one snapshot generation off the Raft pass (PD-753): `rustegond` hands it to its
/// blocking pool. Without one (tests, the simulator) a snapshot is generated inside the pass.
pub type SnapshotSpawner = Arc<dyn Fn(Box<dyn FnOnce() + Send>) + Send + Sync>;

/// A snapshot generation started off the pass, by `(range, follower)`.
enum Generation {
    /// Still running.
    Running,
    /// Done: the snapshot (and its staged payload) or why it failed.
    Done(Result<(SnapshotData, Option<Outgoing>), String>),
}

/// The node's engine as the [`SnapshotSource`] of its groups.
struct EngineSnapshots {
    engine: Arc<LsmEngine>,
    staging: Mutex<Option<SnapshotStaging>>,
    /// Staged snapshots not yet taken by the transport, by `(range, follower)`: raft-rs sends
    /// a follower one snapshot at a time, so a newer one replaces (and deletes) an older one.
    outgoing: Mutex<BTreeMap<(u64, u64), Outgoing>>,
    /// Numbers staging files and tokens.
    serial: AtomicU64,
    /// Snapshots generated into a staging file.
    staged: AtomicU64,
    /// The key spans of the store's ranges (a copy: raft-rs asks for a snapshot from inside a
    /// pass, with the store locked).
    ranges: Mutex<BTreeMap<u64, RangeDescriptor>>,
    /// Where generations run off the pass ([`RaftStore::set_snapshot_spawner`]); `None`: in it.
    spawner: Mutex<Option<SnapshotSpawner>>,
    /// Generations started off the pass, by `(range, follower)`.
    generations: Arc<Mutex<BTreeMap<(u64, u64), Generation>>>,
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl EngineSnapshots {
    /// Where the payload of a snapshot of `group` spills, numbered `serial`.
    fn spill(&self, serial: u64) -> Option<SpillTo> {
        locked(&self.staging).as_ref().map(|s| SpillTo {
            fs: Arc::clone(&s.fs),
            rng: Arc::clone(&s.rng),
            path: s.dir.join(format!("out-{serial:020}.snap")),
            threshold: s.threshold,
        })
    }

    /// Hands a generated snapshot to raft-rs, its staged payload to the transport.
    fn hand_over(
        &self,
        group: u64,
        to: u64,
        (mut snapshot, staged): (SnapshotData, Option<Outgoing>),
    ) -> SnapshotData {
        if let Some((serial, payload)) = staged {
            snapshot.data = staged_token(serial);
            locked(&self.outgoing).insert((group, to), (serial, payload));
            self.staged.fetch_add(1, Ordering::Relaxed);
        }
        snapshot
    }
}

impl SnapshotSource for EngineSnapshots {
    fn snapshot(&self, group: u64, to: u64) -> Result<Option<SnapshotData>, String> {
        let key = (group, to);
        // A generation finished off the pass: it is the answer to this request (raft-rs checks
        // it is recent enough, and asks again otherwise, which starts a new one).
        // Taken out first: the guard must not live through the arms, which lock again.
        let finished = locked(&self.generations).remove(&key);
        match finished {
            Some(Generation::Running) => {
                locked(&self.generations).insert(key, Generation::Running);
                return Ok(None);
            }
            Some(Generation::Done(done)) => {
                return done.map(|d| Some(self.hand_over(group, to, d)));
            }
            None => {}
        }
        // The previous snapshot for this follower is stale once raft-rs asks for a new one.
        drop(locked(&self.outgoing).remove(&key));
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let spill = self.spill(serial);
        let range = locked(&self.ranges)
            .get(&group)
            .cloned()
            .ok_or_else(|| format!("no replica of range {group}"))?;
        // The engine snapshot and the descriptor are taken here, inside the pass, at one
        // instant: the generation reads only them, so the store may apply meanwhile (PD-753).
        let at = self.engine.snapshot();
        let spawner = locked(&self.spawner).clone();
        let Some(spawner) = spawner else {
            let generated = raft_snapshot::generate_range_at(&self.engine, &at, &range, spill)
                .map_err(|e| e.to_string())?;
            let staged = generated.1.map(|payload| (serial, payload));
            return Ok(Some(self.hand_over(group, to, (generated.0, staged))));
        };
        // A long generation (tens of seconds for a large range under load, PD-753) inside the
        // pass held the worker's lock, stalling every range of that worker: off the pass.
        locked(&self.generations).insert(key, Generation::Running);
        let (engine, generations) = (Arc::clone(&self.engine), Arc::clone(&self.generations));
        spawner(Box::new(move || {
            let done = raft_snapshot::generate_range_at(&engine, &at, &range, spill)
                .map(|(snapshot, staged)| (snapshot, staged.map(|payload| (serial, payload))))
                .map_err(|e| e.to_string());
            drop(at);
            locked(&generations).insert(key, Generation::Done(done));
        }));
        Ok(None)
    }
}

/// The node's replicated ranges (module docs).
pub struct RaftStore {
    engine: Arc<LsmEngine>,
    /// The driver's snapshot source, kept for its staging configuration and outgoing files.
    snapshots: Arc<EngineSnapshots>,
    transport: Arc<dyn Transport>,
    /// The node's log store, shared by every worker's driver.
    log: SharedLog,
    /// The raft workers, at least one; a range belongs to `worker_index(range_id, len)`.
    /// **Lock order**: a thread holds at most one worker lock at a time; under it, it may take
    /// the log store's lock and the leaf locks (`serving`, `snapshots.*`), never another
    /// worker's lock. Operations over all ranges visit the workers one after the other.
    workers: Vec<Worker>,
    /// The node's HLC, merged with every applied state ([`RaftStore::with_hlc`]).
    hlc: Option<Arc<Hlc>>,
    /// Why a worker failed ([`Inner::failed`]), and why the log store did ([`RaftStore::failure`]).
    failure: OnceLock<String>,
    log_failure: Arc<OnceLock<String>>,
    /// Ranges reopened after a snapshot failed to install (PD-310 (c)).
    installs_failed: AtomicU64,
    /// Epoch leases this store's ranges fell back to v1 (ADR-045 point 7, PD-684).
    epoch_fallbacks: AtomicU64,
    /// Commands and leases this store appended as a leader ([`RaftStore::proposals`]).
    proposals: AtomicU64,
    /// How the store runs its leases; `None`: no leases ([`RaftStore::with_leases`]).
    leases: Option<LeaseOptions>,
    /// The node's liveness view: epoch leases on every range that does not hold the liveness
    /// records ([`RaftStore::with_liveness`], ADR-045); `None`: expiration leases only.
    liveness: Option<Arc<NodeLiveness>>,
    /// Epoch increments the lease maintenance asks for: `(node, epoch)` (ADR-045 point 4).
    epoch_increments: Mutex<std::collections::BTreeSet<(u64, u64)>>,
    /// Per range, what its reads check (module docs, "Leases"). Locked after a worker lock,
    /// never before it.
    serving: Mutex<BTreeMap<u64, Serving>>,
    /// Per range, the last proposal whose proposer gave up waiting
    /// ([`RaftStore::await_decided`], PD-830). Leaf lock.
    undecided: Mutex<BTreeMap<u64, Ticket>>,
    /// Whether `undecided` may hold anything: what the hot path looks at.
    any_undecided: std::sync::atomic::AtomicBool,
    /// Per range, its replicated GC floor (ADR-048; [`RaftStore::gc_floor`]). A leaf lock.
    floors: Mutex<BTreeMap<u64, Arc<GcThreshold>>>,
    /// Flow control bound of the groups opened from now on ([`RaftStore::with_max_inflight_bytes`]).
    max_inflight_bytes: u64,
    /// Set for good by the clock offset monitor ([`RaftStore::fence_clock`]).
    clock_fenced: std::sync::atomic::AtomicBool,
    /// Splits and merges (`admin` module): the store's range layout and its lifecycle.
    layout: admin::Layout,
    /// How a replica created for a leader's message opens (PD-670; `replicas` module);
    /// `None`: messages of unknown ranges are dropped.
    replica_template: Mutex<Option<RangeOptions>>,
}

impl std::fmt::Debug for RaftStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftStore").finish_non_exhaustive()
    }
}

/// The sink of the store's passes.
struct Applier<'a> {
    store: &'a RaftStore,
    /// The worker whose passes these are.
    worker: usize,
    /// Where applied splits, merges and snapshots leave what is done after the passes.
    actions: &'a mut Vec<admin::Action>,
    engine: &'a LsmEngine,
    transport: &'a dyn Transport,
    ranges: &'a mut BTreeMap<u64, Range>,
    installed: &'a mut u64,
    staged: &'a mut BTreeMap<u64, Staged>,
    hlc: Option<&'a Hlc>,
    closed_violations: &'a mut u64,
}

/// Merges an applied state's `max_ts` into the node's HLC (PD-c, linearizability across a
/// leader change; consistency.md §2, replication.md §2 "Raft replica").
///
/// Why it is enough: every command's `ts` is taken from the proposer's HLC after every
/// timestamp its batch writes (commit timestamp, versions) was merged into that HLC, so
/// `cmd.ts` is above all of them; `max_ts` is the largest `ts` of the commands applied up to
/// here. A leader serves a proposal or a read-write evaluation only once it applied an entry of
/// its own term (`leads_applied`, PD-271), so it applied every entry committed before its term,
/// in particular every acknowledged commit, and merged their timestamps here first. Its next
/// `Hlc::now` is therefore above every acknowledged commit timestamp, whatever the skew of its
/// physical clock: a transaction it starts after an acknowledgement reads the acknowledged
/// write. Followers merge too, so the bound also holds for a follower about to lead.
fn merge_hlc(hlc: Option<&Hlc>, state: &RangeAppliedState) {
    if let Some(hlc) = hlc {
        hlc.update(state.max_ts);
    }
}

/// ADR-048: raises `floor`, the range's GC floor, to the one `entry` sets, if any (before the
/// caller writes the entry), and returns the entry to apply.
fn floor_of(
    engine: &LsmEngine,
    store: &RaftStore,
    group: u64,
    floor: &GcThreshold,
    trigger: Option<&Trigger>,
    entry: Committed,
) -> Committed {
    let entry = with_trigger_floor(engine, store, group, floor.get(), trigger, entry);
    if let Committed::Command { payload, .. } = &entry
        && let Some(new) = gc_floor::in_command(group, payload)
    {
        floor.advance(new);
    }
    entry
}

/// ADR-048: a split gives the right range the left one's GC floor, a merge keeps the larger
/// of the two. Decided here, from the replicated state at the entry's position, and added
/// as the command's last put: a floor carried by the proposal could be older than a GC of
/// the left range applied since, which would lower the persisted floor. The right range of
/// a merge applied its freeze, which refuses GC commands, so its floor is final; a replica
/// whose right range did not apply it waits for a snapshot of the merged range
/// (`admin` module), which carries the leader's floor.
fn with_trigger_floor(
    engine: &LsmEngine,
    store: &RaftStore,
    group: u64,
    left: Timestamp,
    trigger: Option<&Trigger>,
    entry: Committed,
) -> Committed {
    let (target, floor) = match trigger {
        Some(Trigger::Split { right, .. }) => (*right, left),
        Some(Trigger::Merge { right, .. }) => {
            let persisted = gc_floor::read_floor(engine, *right)
                .ok()
                .flatten()
                .unwrap_or(Timestamp::MIN);
            let right = store.gc_floor(*right).get().max(persisted);
            (group, left.max(right))
        }
        _ => return entry,
    };
    let Committed::Command {
        index,
        term,
        payload,
    } = entry
    else {
        return entry;
    };
    if floor == Timestamp::MIN {
        return Committed::Command {
            index,
            term,
            payload,
        };
    }
    // An undecodable payload is left alone: its apply fails and poisons the replica.
    let payload = match ReplicaCommand::decode(&payload) {
        Ok(mut command) => {
            gc_floor::append(&mut command.batch, target, floor);
            command.encode().unwrap_or(payload)
        }
        Err(_) => payload,
    };
    Committed::Command {
        index,
        term,
        payload,
    }
}

impl Sink for Applier<'_> {
    fn install_snapshot(
        &mut self,
        group: u64,
        snapshot: SnapshotData,
    ) -> rustegon_raft::group::Result<()> {
        if !self.ranges.contains_key(&group) {
            return Err(GroupError::Invalid(format!(
                "snapshot for unknown range {group}"
            )));
        }
        let position = (snapshot.index, snapshot.term);
        // A payload is never empty: empty data means the transport staged it (`step_staged`).
        let data: Arc<dyn File> = if snapshot.data.is_empty() {
            let staged = self
                .staged
                .remove(&group)
                .filter(|s| (s.index, s.term) == position)
                .ok_or_else(|| {
                    GroupError::Invalid(format!(
                        "range {group}: snapshot at {}/{} without its data",
                        snapshot.index, snapshot.term
                    ))
                })?;
            staged.data
        } else {
            Arc::new(MemFile::from_bytes(snapshot.data))
        };
        // A snapshot that covers keys of other local ranges (merges this replica missed) waits
        // until they are destroyed (`admin` module).
        let refused = self.before_install(group, &data).err();
        let range = self
            .ranges
            .get_mut(&group)
            .ok_or_else(|| GroupError::Invalid(format!("snapshot for unknown range {group}")))?;
        if let Some(e) = refused {
            info!(range_id = group, reason = %e, "snapshot install deferred");
            range.poisoned = true;
            range.closed = true;
            return Err(GroupError::Invalid(format!("installing a snapshot: {e}")));
        }
        // Every batch applied before is made durable first (PD-546): the ingest is durable at
        // once and the log that rebuilt the old state is dropped by the next write, so a batch
        // left in a memtable would be lost by a crash with no log to replay it from. With
        // splits that matters beyond this range: a split applied by this range wrote the
        // whole base state of the range it created, which only this range's log holds.
        if let Err(e) = self.engine.flush() {
            error!(range_id = group, error = %e, "flushing before a snapshot install failed");
            range.poisoned = true;
            range.closed = true;
            return Err(GroupError::Invalid(format!("installing a snapshot: {e}")));
        }
        // Durable on return: the log that rebuilt the old state is dropped by the next write.
        let state = match raft_snapshot::install_from(self.engine, group, position, &data) {
            Ok(state) => state,
            Err(e) => {
                // PD-310 (c): the driver closes the group without writing its half cycle; the
                // range refuses requests until the store opened it again (`reopen_closed`).
                error!(range_id = group, error = %e, "installing a snapshot failed");
                range.poisoned = true;
                range.closed = true;
                return Err(GroupError::Invalid(format!("installing a snapshot: {e}")));
            }
        };
        range.state = state;
        range.lag.reset(&state);
        range.reload_lease(self.engine, &state);
        self.store.layout.set_frozen(group, range.frozen.is_some());
        // A snapshot stands for the commands it covers: their timestamps are below `max_ts`.
        merge_hlc(self.hlc, &state);
        // The ingest is durable at once, and it flushed every memtable holding the range.
        range.unflushed.clear();
        // The snapshot replaced the whole state and raft-rs installs none below its commit
        // index, so it covers every entry skipped while the range was poisoned.
        if range.poisoned {
            info!(range_id = group, "poisoned range recovered by a snapshot");
            range.poisoned = false;
        }
        range.durable = state.applied_index;
        range.cover_waiters(state);
        *self.installed += 1;
        info!(
            range_id = group,
            applied = state.applied_index,
            term = state.applied_term,
            "range installed a snapshot"
        );
        self.store.layout.record_applied(group, state.applied_index);
        self.after_install(group);
        Ok(())
    }

    fn send(&mut self, group: u64, message: PeerMessage) {
        self.transport.send(group, message);
    }

    fn apply(&mut self, group: u64, entry: Committed) {
        // A range subsumed by a merge or overlapped by a snapshot of another range applies
        // nothing more: its keys may belong to that range already (`admin` module).
        if self.store.layout.is_condemned(group) {
            return;
        }
        let Some(range) = self.ranges.get_mut(&group) else {
            return;
        };
        if range.poisoned {
            return;
        }
        let index = entry.index();
        // A meta1 update (`crate::meta1`, PD-540 (d)): its writes are decided now.
        let Some(entry) = resolve_meta1(self.engine, group, entry, &self.store.layout) else {
            range.poisoned = true;
            return;
        };
        // A split, freeze or merge (`range_split`) applies only on the state it was proposed
        // on, decided by the replicated state alone so that every replica decides alike;
        // otherwise its entry applies as an empty one.
        let trigger = match &entry {
            Committed::Command { payload, .. } => Trigger::in_command(group, payload),
            _ => None,
        };
        let (entry, trigger) = match trigger {
            Some(t) if !admin::trigger_applies(&t, &range.descriptor, range.frozen) => {
                info!(range_id = group, index, trigger = ?t, "stale range trigger applied empty");
                let term = match entry {
                    Committed::Command { term, .. }
                    | Committed::Empty { term, .. }
                    | Committed::Membership { term, .. } => term,
                };
                (Committed::Empty { index, term }, None)
            }
            t => (entry, t),
        };
        // ADR-048: the floor rises before the deletions it allows are written (`gc_floor`).
        let entry = floor_of(
            self.engine,
            self.store,
            group,
            &range.floor,
            trigger.as_ref(),
            entry,
        );
        let (lease, closed) = match &entry {
            Committed::Command { payload, .. } => {
                let closed = closed_ts::in_command(group, payload);
                // TC-REP-006 (module docs, "Closed timestamps"): what the last applied closed
                // timestamp promised. Counted, not refused: the entry is committed.
                if let Some((before, _)) = range.closed_ts {
                    let broken = closed_ts::writes_at_or_below(payload, before)
                        + u64::from(closed.is_some_and(|ct| ct <= before));
                    if broken > 0 {
                        error!(range_id = group, index, ?before, "closed timestamp broken");
                        *self.closed_violations += broken;
                    }
                }
                (Lease::in_command(group, payload), closed)
            }
            _ => (None, None),
        };
        // Fault points (PD-490): the node dies before or after the engine write of an entry
        // it learned committed; poisoned, it applies nothing more until its restart.
        let node = range.options.replica_id;
        if fault_point!("cluster.apply.before_write", node).is_crash() {
            range.poisoned = true;
            return;
        }
        // A membership change carries the descriptor along (PD-671). A replica created for a
        // leader's message holds a placeholder descriptor: it writes none, its snapshot brings
        // the real one. Range 1 keeps its replicas after a removal (the membership API's M5
        // behaviour); any other range removed from this node is destroyed (`replicas`).
        let (changed, removed) = membership_descriptor(range, group, &entry);
        match apply_committed(self.engine, &range.state, entry, changed.as_ref()) {
            Ok(_) if fault_point!("cluster.apply.after_write", node).is_crash() => {
                range.poisoned = true;
            }
            Ok((state, seqno)) => {
                merge_hlc(self.hlc, &state);
                if let Some(lease) = lease {
                    debug!(range_id = group, index, ?lease, "range lease applied");
                    range.lease = Some(lease);
                    // Any lease applied after a transfer was proposed is at or past its index.
                    range.relinquished = None;
                }
                if let Some(ct) = closed {
                    range.closed_ts = Some((ct, index));
                }
                if let Some(next) = changed {
                    range.descriptor = next.clone();
                    locked(&self.store.snapshots.ranges).insert(group, next);
                    self.store.layout.bump();
                    if removed {
                        info!(range_id = group, index, "replica removed from its range");
                        self.actions
                            .push(admin::Action::Removed { range_id: group });
                    }
                }
                range.state = state;
                range.lag.record(&state);
                range.unflushed.push_back((index, seqno));
                if let Some(slot) = range.waiting.get_mut(&index) {
                    *slot = Slot::Applied(state);
                }
                self.store.layout.record_applied(group, index);
                if let Some(trigger) = trigger {
                    self.on_trigger(group, trigger, index);
                }
            }
            Err(e) => {
                error!(range_id = group, index, error = %e, "applying a committed entry failed");
                range.poisoned = true;
            }
        }
    }
}

/// For a membership change applied by `range` (`group`), the range's next descriptor and
/// whether this replica was removed (`Applier::apply`, PD-671); `(None, false)` otherwise, and
/// for a replica created for a message (its placeholder descriptor is not written).
fn membership_descriptor(
    range: &Range,
    group: u64,
    entry: &Committed,
) -> (Option<RangeDescriptor>, bool) {
    let me = range.options.replica_id;
    match entry {
        Committed::Membership { membership, .. } if !range.uninit => {
            let next = range.descriptor.after_change(membership);
            let removed = range.descriptor.lists(me)
                && !next.lists(me)
                && group != range_desc::FIRST_RANGE_ID;
            (Some(next), removed)
        }
        _ => (None, false),
    }
}

/// `entry` with the batch of a meta1 update (`crate::meta1`, PD-540 (d)) decided from this
/// replica's meta1 entries, which nothing but range 1's log (and its snapshots) changes, so
/// every replica of range 1 decides alike; any other entry as it is. A record that does not
/// decode applies empty everywhere; `None` on a storage error (the replica stops, as for any
/// failed apply).
fn resolve_meta1(
    engine: &LsmEngine,
    group: u64,
    entry: Committed,
    layout: &admin::Layout,
) -> Option<Committed> {
    let Committed::Command {
        index,
        term,
        payload,
    } = entry
    else {
        return Some(entry);
    };
    let Some((cmd, update)) = meta1::in_command(group, &payload) else {
        return Some(Committed::Command {
            index,
            term,
            payload,
        });
    };
    let update = update.unwrap_or_else(|e| {
        error!(range_id = group, index, error = %e, "meta1 update applied empty");
        Vec::new()
    });
    match meta1::resolve(engine, &update)
        .inspect(|batch| {
            // Routers that read meta1 for ranges without a local replica (PD-623) rebuild.
            if !batch.is_empty() {
                layout.bump();
            }
        })
        .and_then(|batch| Ok(ReplicaCommand::new(cmd.ts, batch).encode()?))
    {
        Ok(payload) => Some(Committed::Command {
            index,
            term,
            payload,
        }),
        Err(e) => {
            error!(range_id = group, index, error = %e, "applying a meta1 update failed");
            None
        }
    }
}

/// A `NotLeader` refusal of a proposal that was not appended to the log, as
/// [`ReplicaError::Unproposed`] (PD-610); any other error as it is.
fn unproposed(e: ReplicaError) -> ReplicaError {
    match e {
        ReplicaError::NotLeader { range_id, leader } => {
            ReplicaError::Unproposed { range_id, leader }
        }
        other => other,
    }
}

fn group_error(range_id: u64, e: GroupError) -> ReplicaError {
    match e {
        GroupError::NotLeader { leader } => ReplicaError::NotLeader { range_id, leader },
        // A replica that was removed from its group leads nothing.
        GroupError::Removed => ReplicaError::NotLeader {
            range_id,
            leader: None,
        },
        GroupError::Log(e) => ReplicaError::Log(e.into()),
        other => MvccError::InvalidArgument(format!("range {range_id}: {other}")).into(),
    }
}

impl RaftStore {
    /// A store without ranges on `engine` and `log`.
    #[must_use]
    pub fn new(engine: Arc<LsmEngine>, log: SharedLog, transport: Arc<dyn Transport>) -> Self {
        let snapshots = Arc::new(EngineSnapshots {
            engine: Arc::clone(&engine),
            staging: Mutex::new(None),
            outgoing: Mutex::new(BTreeMap::new()),
            serial: AtomicU64::new(0),
            staged: AtomicU64::new(0),
            ranges: Mutex::new(BTreeMap::new()),
            spawner: Mutex::new(None),
            generations: Arc::new(Mutex::new(BTreeMap::new())),
        });
        let workers = vec![Self::new_worker(&log, &snapshots, 0)];
        let log_failure = locked(&log).failure();
        let store = Self {
            failure: OnceLock::new(),
            log_failure,
            engine,
            snapshots,
            transport,
            log,
            workers,
            hlc: None,
            installs_failed: AtomicU64::new(0),
            epoch_fallbacks: AtomicU64::new(0),
            proposals: AtomicU64::new(0),
            leases: None,
            liveness: None,
            epoch_increments: Mutex::new(std::collections::BTreeSet::new()),
            serving: Mutex::new(BTreeMap::new()),
            undecided: Mutex::new(BTreeMap::new()),
            any_undecided: std::sync::atomic::AtomicBool::new(false),
            floors: Mutex::new(BTreeMap::new()),
            max_inflight_bytes: rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES,
            clock_fenced: std::sync::atomic::AtomicBool::new(false),
            layout: admin::Layout::default(),
            replica_template: Mutex::new(None),
        };
        store.recover_tombstones();
        store
    }

    /// Loads the replica tombstones of earlier runs and finishes the destructions a crash
    /// interrupted between the durable engine batch and the log removal (PD-741,
    /// [`crate::replica_tombstone`]): the log of a tombstoned range is the destroyed
    /// replica's, never a live one's, so it is dropped. A failure is logged; the opens then
    /// read the tombstones again and report it (`open_range_with`).
    fn recover_tombstones(&self) {
        let tombstones = match replica_tombstone::read_all(&self.engine) {
            Ok(tombstones) => tombstones,
            Err(e) => {
                error!(error = %e, "reading the replica tombstones failed");
                return;
            }
        };
        let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
        for (range_id, tombstone) in tombstones {
            self.layout.load(range_id, tombstone);
            if log.groups().any(|g| g == range_id) {
                let mut batch = LogBatch::new();
                batch.remove_group(range_id);
                match log.write(&batch) {
                    Ok(()) => info!(range_id, "finished the destruction of a replica"),
                    Err(e) => {
                        error!(range_id, error = %e, "dropping a destroyed replica's log failed");
                    }
                }
            }
        }
    }

    fn new_worker(log: &SharedLog, snapshots: &Arc<EngineSnapshots>, index: usize) -> Worker {
        let mut driver = RaftDriver::new(log.clone());
        driver.set_snapshot_source(Arc::clone(snapshots) as _);
        Worker {
            inner: Mutex::new(Inner {
                worker: index,
                driver,
                ranges: BTreeMap::new(),
                failed: false,
                snapshots_installed: 0,
                purge_violations: 0,
                closed_violations: 0,
                staged: BTreeMap::new(),
                actions: Vec::new(),
            }),
            progressed: Condvar::new(),
        }
    }

    /// Runs the store's ranges on `workers` raft workers (`raft.workers`, replication.md §2
    /// "Raft workers"; 0 counts as 1). Default: 1, every range under one lock. Set it before
    /// the first [`RaftStore::open_range`]: it replaces the (empty) workers.
    #[must_use]
    pub fn with_workers(mut self, workers: usize) -> Self {
        self.workers = (0..workers.max(1))
            .map(|i| Self::new_worker(&self.log, &self.snapshots, i))
            .collect();
        self
    }

    /// The number of raft workers of the store.
    #[must_use]
    pub fn workers(&self) -> usize {
        self.workers.len()
    }

    /// The worker that runs `range_id`: the one it was placed on (a range created by a split
    /// runs on its left range's worker, `admin` module), otherwise `worker_index` (stable for a
    /// given worker count).
    #[must_use]
    pub fn worker_of(&self, range_id: u64) -> usize {
        self.layout
            .placed(range_id)
            .filter(|w| *w < self.workers.len())
            .unwrap_or_else(|| worker_index(range_id, self.workers.len()))
    }

    /// As leader, sends each follower at most `bytes` of log entries beyond what it
    /// acknowledged (`raft.max_inflight_bytes`, replication.md §7 "Flow control"; 0 = no
    /// bound, tests only). Default: [`rustegon_raft::settings::DEFAULT_MAX_INFLIGHT_BYTES`].
    /// Set it before the first [`RaftStore::open_range`].
    #[must_use]
    pub fn with_max_inflight_bytes(mut self, bytes: u64) -> Self {
        self.max_inflight_bytes = bytes;
        self
    }

    /// As leader of `range_id`, the bytes of log entries in flight to each follower that was
    /// sent any in this term (replication.md §7 "Flow control"), by replica id; empty
    /// elsewhere.
    #[must_use]
    pub fn inflight_bytes(&self, range_id: u64) -> Vec<(u64, u64)> {
        self.lock(range_id)
            .driver
            .group(range_id)
            .map(rustegon_raft::group::RaftGroup::inflight_bytes)
            .unwrap_or_default()
    }

    /// Stops this replica for good from serving reads, evaluating proposals and acquiring or
    /// extending leases (consistency.md §6, PD-410): the clock offset monitor found this node's
    /// clock beyond the bound, so its leases can no longer be trusted. The process shuts down
    /// next; nothing clears the fence.
    pub fn fence_clock(&self) {
        // SeqCst: a read that starts after this returns sees it.
        self.clock_fenced.store(true, Ordering::SeqCst);
    }

    /// Whether [`RaftStore::fence_clock`] was called.
    #[must_use]
    pub fn clock_fenced(&self) -> bool {
        self.clock_fenced.load(Ordering::SeqCst)
    }

    /// Runs the store's ranges under leases (module docs, "Leases"; replication.md §4): from
    /// now on a replica proposes commands and serves reads only as the holder of its range's
    /// lease, and the ticker acquires, extends and takes over leases. `hlc` is the node's HLC,
    /// as for [`RaftStore::with_hlc`] (which this implies). Set it before the first
    /// [`RaftStore::open_range`].
    #[must_use]
    pub fn with_leases(mut self, hlc: Arc<Hlc>, options: LeaseOptions) -> Self {
        self.hlc = Some(hlc);
        self.leases = Some(options);
        self
    }

    /// Runs epoch leases (ADR-045) over `liveness`, this node's view of the liveness records,
    /// on every range whose span does not hold those records; only with
    /// [`RaftStore::with_leases`]. The view must be fed by the node's heartbeats, and the
    /// increments of [`RaftStore::take_epoch_increments`] run, or no epoch lease of another
    /// node is ever taken over.
    #[must_use]
    pub fn with_liveness(mut self, liveness: Arc<NodeLiveness>) -> Self {
        self.liveness = Some(liveness);
        self
    }

    /// The node's liveness view, when it runs liveness ([`RaftStore::with_liveness`]).
    #[must_use]
    pub fn liveness(&self) -> Option<&Arc<NodeLiveness>> {
        self.liveness.as_ref()
    }

    /// The epoch increments asked for since the last call, `(node, expected epoch)`: the
    /// node runs each as `increment_epoch` in range 1, which re-checks that the record
    /// expired (PD-631), and merges the result into the liveness view (ADR-045 point 4).
    #[must_use]
    pub fn take_epoch_increments(&self) -> Vec<(u64, u64)> {
        std::mem::take(&mut *locked(&self.epoch_increments))
            .into_iter()
            .collect()
    }

    /// The liveness view when `range` runs epoch leases (ADR-045 "Scope").
    fn epoch_view(&self, range: &Range) -> Option<&NodeLiveness> {
        self.liveness
            .as_deref()
            .filter(|_| !holds_liveness(&range.descriptor.start, &range.descriptor.end))
    }

    /// Wall time (nanoseconds) until which `lease` is valid as this node, replica `me`, sees
    /// it: a v1 lease's expiration; for a v2 lease of this replica its own record's expiration
    /// while it holds the epoch (0 otherwise); for another holder's v2 lease the expiration of
    /// its record of that epoch while live, `u64::MAX` while this view has not seen that epoch
    /// yet, 0 once expired or ended. Only the first two decide what this replica serves; the
    /// third serves routing hints and lease counts, never a take-over
    /// ([`RaftStore::maintain_leases`] asks [`NodeLiveness::epoch_lease`] itself).
    fn lease_until(&self, me: u64, lease: &Lease) -> u64 {
        let epoch = match lease.term {
            LeaseTerm::Expiration(expiration) => return expiration.wall,
            LeaseTerm::Epoch(epoch) => epoch,
        };
        let (Some(liveness), Some(options)) = (&self.liveness, &self.leases) else {
            return 0;
        };
        if lease.holder == me {
            return liveness.own_lease_until(epoch).map_or(0, |e| e.wall);
        }
        match liveness.epoch_lease(lease.holder, epoch, options.max_clock_offset) {
            EpochLeaseState::Live(expiration) => expiration.wall,
            EpochLeaseState::Unknown => u64::MAX,
            EpochLeaseState::Expired | EpochLeaseState::Ended(_) => 0,
        }
    }

    /// Merges the applied state of every range into `hlc` from now on, so that the node's
    /// transactions start above every command it applied (see `merge_hlc`). Set it before
    /// the first [`RaftStore::open_range`]: the node's coordinator must use this same `hlc`.
    #[must_use]
    pub fn with_hlc(mut self, hlc: Arc<Hlc>) -> Self {
        self.hlc = Some(hlc);
        self
    }

    /// The node's engine.
    #[must_use]
    pub fn engine(&self) -> &Arc<LsmEngine> {
        &self.engine
    }

    /// Locks the worker that runs `range_id`.
    fn lock(&self, range_id: u64) -> MutexGuard<'_, Inner> {
        self.lock_worker(self.worker_of(range_id))
    }

    fn lock_worker(&self, worker: usize) -> MutexGuard<'_, Inner> {
        // A panic of another holder is reported through `failed` / `poisoned` by whoever
        // observes its effects; the lock itself stays usable.
        self.workers[worker]
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Sums `f` over the workers, locking one at a time.
    fn sum_workers(&self, f: impl Fn(&Inner) -> u64) -> u64 {
        (0..self.workers.len())
            .map(|w| f(&self.lock_worker(w)))
            .sum()
    }

    /// Runs passes until no group has work, asks for the purges the round made possible, then
    /// wakes the waiters.
    fn settle(&self, inner: &mut Inner) {
        loop {
            self.run_passes(inner);
            // What applied splits, merges and snapshots left to do (`admin` module): run here
            // when the range is this worker's, else handed to its worker; then the passes
            // again, for the groups just opened.
            let actions = std::mem::take(&mut inner.actions);
            if actions.is_empty() || inner.failed {
                break;
            }
            for action in actions {
                if self.worker_of(action.range_id()) == inner.worker {
                    self.run_action(inner, action);
                } else {
                    self.layout.defer(action);
                }
            }
        }
        let Inner {
            worker,
            driver,
            ranges,
            failed,
            purge_violations,
            ..
        } = inner;
        if !*failed {
            *purge_violations += self.plan_purges(driver, ranges);
        }
        self.publish_serving(driver, ranges, *failed);
        self.workers[*worker].progressed.notify_all();
    }

    /// Runs passes until no group has work (`settle`).
    fn run_passes(&self, inner: &mut Inner) {
        let Inner {
            worker,
            driver,
            ranges,
            failed,
            snapshots_installed,
            closed_violations,
            staged,
            actions,
            ..
        } = inner;
        let mut applier = Applier {
            store: self,
            worker: *worker,
            engine: &self.engine,
            transport: &*self.transport,
            ranges,
            installed: snapshots_installed,
            staged,
            hlc: self.hlc.as_deref(),
            closed_violations,
            actions,
        };
        while !*failed {
            match driver.pass(&mut applier) {
                // Idle: done, unless a poisoned range just asked for a snapshot or handed its
                // leadership over (messages to send).
                Ok(pass) if pass.groups == 0 => {
                    if !Self::request_snapshots(driver, applier.ranges) {
                        break;
                    }
                }
                Ok(pass) if pass.closed > 0 => {
                    if let Err(e) = self.reopen_closed(driver, applier.ranges) {
                        error!(error = %e, "reopening a range failed; the store must be reopened");
                        *failed = true;
                        let _ = self.failure.set(format!("reopening a range failed: {e}"));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    error!(error = %e, "raft pass failed; the store must be reopened");
                    *failed = true;
                    let _ = self.failure.set(format!("raft pass failed: {e}"));
                }
            }
        }
    }

    /// Publishes, for the reads, whether this replica serves each range and until when
    /// ([`RaftStore::read_fence`]): it leads with its own term applied, holds the applied
    /// lease and did not give it away. Called with the store locked, after every round of
    /// passes; why a copy that is stale in between is harmless is in replication.md §4
    /// "Serving".
    fn publish_serving(&self, driver: &RaftDriver, ranges: &BTreeMap<u64, Range>, failed: bool) {
        if self.leases.is_none() {
            return;
        }
        let mut serving = locked(&self.serving);
        for (&range_id, range) in ranges {
            let complete = driver
                .group(range_id)
                .is_some_and(|g| g.is_leader() && range.state.applied_term == g.term());
            let lease = range.lease.filter(|_| {
                complete && !failed && !range.poisoned && !range.uninit && range.holds_lease()
            });
            let entry = serving.entry(range_id).or_default();
            entry.until = lease.map_or(0, |l| self.lease_until(range.options.replica_id, &l));
            entry.start = lease.map_or(Timestamp::MIN, |l| l.start);
        }
    }

    /// The physical clock in nanoseconds since the Unix epoch.
    fn physical(options: &LeaseOptions) -> u64 {
        options
            .clock
            .wall()
            .duration_since(UNIX_EPOCH)
            .map_or(0, nanos)
    }

    /// Whether the range's last lease proposal is still in flight; forgets it once its fate
    /// is known (applied, or dropped by a leader change).
    fn lease_proposal_pending(inner: &mut Inner, range_id: u64) -> bool {
        let Some(ticket) = inner.ranges.get(&range_id).and_then(|r| r.lease_pending) else {
            return false;
        };
        if Self::outcome(inner, &ticket).is_none() {
            return true;
        }
        if let Some(range) = inner.ranges.get_mut(&range_id) {
            range.lease_pending = None;
        }
        false
    }

    /// Acquires, extends or takes over the lease of every range this replica leads with its
    /// own term applied (replication.md §4 "Acquisition", "Extension"; module docs, "Leases").
    /// Called from the tick, with the store locked; the caller runs the passes.
    // One decision table per range (v1 and epoch leases, ADR-045): split, its cases would be
    // read apart from the safety argument they share.
    #[allow(clippy::too_many_lines)]
    fn maintain_leases(&self, inner: &mut Inner) {
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return;
        };
        if inner.failed || self.clock_fenced() {
            return;
        }
        let duration = nanos(options.duration);
        let ids: Vec<u64> = inner.ranges.keys().copied().collect();
        for range_id in ids {
            // One lease proposal at a time: the next one is decided on a state that holds it,
            // or knows it was dropped.
            if Self::lease_proposal_pending(inner, range_id) {
                continue;
            }
            let (Some(range), Some(group)) =
                (inner.ranges.get(&range_id), inner.driver.group(range_id))
            else {
                continue;
            };
            // Only on a complete applied state, and not while raft-rs drops proposals.
            let complete = group.is_leader() && range.state.applied_term == group.term();
            if !complete || range.poisoned || group.transferring() {
                continue;
            }
            let me = range.options.replica_id;
            let now = hlc.now();
            let physical = Self::physical(options);
            let expiration = Timestamp::new(now.wall.saturating_add(duration), 0);
            let offset = nanos(options.max_clock_offset);
            // ADR-045 point 7: a record with at most this much left is about to lapse (its
            // heartbeats fail): the holder falls back to a v1 lease through its own log.
            let margin = offset.saturating_mul(2);
            let view = self.epoch_view(range);
            // The epoch a new lease of this replica is tied to: one it holds, whose record is
            // clear of the fallback margin; otherwise a new lease is a v1 one.
            let usable = view.and_then(|l| {
                let epoch = l.held_epoch()?;
                let until = l.own_lease_until(epoch)?;
                (until.wall > now.wall.saturating_add(margin)).then_some((epoch, until))
            });
            let term = usable.map_or(LeaseTerm::Expiration(expiration), |(e, _)| {
                LeaseTerm::Epoch(e)
            });
            let fresh = |sequence| Lease {
                holder: me,
                sequence,
                start: now,
                term,
            };
            let voters = &group.membership().voters;
            let mut handoff = None;
            let next = match range.lease {
                None => Some(fresh(1)),
                // Its own lease, in use.
                Some(lease) if lease.holder == me && range.relinquished.is_none() => {
                    match lease.term {
                        // ADR-045 point 7: back to v2 (same sequence and start, an extension)
                        // once the record covers every read served under the v1 lease.
                        LeaseTerm::Expiration(old) if usable.is_some_and(|(_, u)| old <= u) => {
                            usable.map(|(e, _)| Lease {
                                term: LeaseTerm::Epoch(e),
                                ..lease
                            })
                        }
                        // With a usable epoch, not extended: the next heartbeat (due before
                        // the record gets within the margin) writes an expiration past `old`,
                        // and the lease converts then. Extending would push `old` past each
                        // heartbeat in turn and could keep the range on v1 for good.
                        LeaseTerm::Expiration(_) if usable.is_some() => None,
                        // Extended once half of it is gone.
                        LeaseTerm::Expiration(old) => {
                            let left = old.wall.saturating_sub(now.wall);
                            // Nothing to propose while the HLC stands still (a physical clock
                            // behind the timestamps this node merged): the lease would not grow.
                            (left <= duration / 2 && expiration > old).then_some(Lease {
                                term: LeaseTerm::Expiration(expiration),
                                ..lease
                            })
                        }
                        LeaseTerm::Epoch(epoch) => {
                            match view.and_then(|l| l.own_lease_until(epoch)) {
                                // In use while the record is clear of the margin and this
                                // replica is still a voter (a removed holder could not be
                                // taken over while live, PD-681).
                                Some(until)
                                    if until.wall > now.wall.saturating_add(margin)
                                        && voters.contains(&me) =>
                                {
                                    None
                                }
                                // ADR-045 point 7: the same lease, as a v1 one through this
                                // range's log. Every read served under the epoch is below
                                // `until − offset`, below the new expiration (`margin` is less
                                // than the lease duration, `LeaseOptions::is_valid`), so a
                                // take-over waiting the v1 lease out starts above them.
                                Some(_) => {
                                    let v1 = (expiration.wall > now.wall).then_some(Lease {
                                        term: LeaseTerm::Expiration(expiration),
                                        ..lease
                                    });
                                    if v1.is_some() {
                                        self.epoch_fallbacks.fetch_add(1, Ordering::Relaxed);
                                    }
                                    v1
                                }
                                // The epoch is not held any more (incremented, or a restart):
                                // a fresh lease at once (ADR-045 point 6: this node's clock is
                                // past every read it served under that epoch, or the restart
                                // put its HLC above them).
                                None => Some(fresh(lease.sequence.saturating_add(1))),
                            }
                        }
                    }
                }
                // Its own lease, given away by a transfer entry that a leader change dropped
                // (the applied state is complete and still names this replica): a new lease,
                // since the old one is never used again.
                Some(lease) if lease.holder == me => Some(fresh(lease.sequence.saturating_add(1))),
                // Another holder's v1 lease: only once it expired on both of this node's
                // clocks, so that holder stopped (clock bound) and `start` is above every read
                // it served.
                Some(lease) => match lease.term {
                    LeaseTerm::Expiration(old) => {
                        let expired = physical.min(now.wall) >= old.wall;
                        expired.then(|| fresh(lease.sequence.saturating_add(1)))
                    }
                    // Another holder's epoch lease (ADR-045 point 4).
                    LeaseTerm::Epoch(epoch) => {
                        let state = self
                            .liveness
                            .as_deref()
                            .map_or(EpochLeaseState::Unknown, |l| {
                                l.epoch_lease(lease.holder, epoch, options.max_clock_offset)
                            });
                        match state {
                            // Ended: the holder serves nothing past `bound − offset` by its
                            // clock, and both clocks here are past `bound`, so `start` (the
                            // HLC now) is above every read it served.
                            EpochLeaseState::Ended(bound) => {
                                let passed = physical.min(now.wall) >= bound.wall;
                                passed.then(|| fresh(lease.sequence.saturating_add(1)))
                            }
                            EpochLeaseState::Expired => {
                                locked(&self.epoch_increments).insert((lease.holder, epoch));
                                None
                            }
                            // Nobody else may use it: the leadership goes to its holder.
                            EpochLeaseState::Live(_) => {
                                handoff = voters.contains(&lease.holder).then_some(lease.holder);
                                None
                            }
                            EpochLeaseState::Unknown => None,
                        }
                    }
                },
            };
            if let Some(to) = handoff {
                Self::hand_leadership_to(inner, range_id, to);
            }
            if let Some(lease) = next {
                self.propose_lease(inner, range_id, &lease, now);
            }
        }
    }

    /// Asks raft-rs to hand the range's leadership to `to`, the live holder of its epoch lease
    /// (ADR-045 point 4): nobody else may use that lease. Nothing when the group refuses (the
    /// next tick asks again).
    fn hand_leadership_to(inner: &mut Inner, range_id: u64, to: u64) {
        if let Some(group) = inner.driver.group_mut(range_id)
            && let Err(e) = group.transfer_leader(to)
        {
            debug!(range_id, to, error = %e, "leadership not handed to the epoch leaseholder");
        }
    }

    /// Proposes `lease` on the leader, bypassing the holder check of [`RaftStore::start`] (a
    /// lease is what makes a holder); remembers it as the range's lease proposal in flight.
    /// Returns its log index. A refusal is logged: whoever leads at the next tick tries again.
    fn propose_lease(
        &self,
        inner: &mut Inner,
        range_id: u64,
        lease: &Lease,
        ts: Timestamp,
    ) -> Option<u64> {
        let proposed = lease
            .command(range_id, ts)
            .encode()
            .map_err(|e| e.to_string())
            .and_then(|payload| {
                let group = inner
                    .driver
                    .group_mut(range_id)
                    .ok_or_else(|| "no group".to_owned())?;
                group.propose(payload).map_err(|e| e.to_string())
            });
        let range = inner.ranges.get_mut(&range_id)?;
        match proposed {
            Ok((index, term)) => {
                self.proposals.fetch_add(1, Ordering::Relaxed);
                range.waiting.insert(index, Slot::Pending);
                range.lease_pending = Some(Ticket {
                    range_id,
                    index,
                    term,
                });
                debug!(range_id, index, ?lease, "range lease proposed");
                Some(index)
            }
            Err(e) => {
                debug!(range_id, error = %e, "range lease proposal refused");
                None
            }
        }
    }

    /// Before a leader transfer to `to`: hands this replica's lease over with it
    /// (replication.md §4 "Transfer with a leader transfer"), if it holds one it may give.
    /// Otherwise the leadership moves alone and the new leader waits the lease out.
    fn hand_lease_over(&self, inner: &mut Inner, range_id: u64, to: u64) {
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return;
        };
        // The last lease proposal may have applied since the last tick looked.
        Self::lease_proposal_pending(inner, range_id);
        let (Some(range), Some(group)) =
            (inner.ranges.get(&range_id), inner.driver.group(range_id))
        else {
            return;
        };
        let me = range.options.replica_id;
        // PD-730: a replica change still in flight may remove `to` after the lease entry is
        // applied; an epoch lease would then name a live non-voter nobody can hand the
        // leadership to or take over from (PD-681), and the range would serve nothing.
        let ready = group.is_leader()
            && range.state.applied_term == group.term()
            && !group.transferring()
            && !group.conf_change_pending()
            && to != me
            && group.membership().voters.contains(&to)
            && range.holds_lease()
            && range.lease_pending.is_none()
            && !range.poisoned;
        let Some(lease) = range.lease.filter(|_| ready) else {
            return;
        };
        // Stop serving first, and choose the new start under the lock the reads check under:
        // every read this replica served, or still serves on the copy it took, is below it.
        let start = {
            let mut serving = locked(&self.serving);
            let served = serving.get_mut(&range_id).map_or(Timestamp::MIN, |s| {
                s.until = 0;
                s.served
            });
            hlc.now().max(served.next())
        };
        // ADR-045 point 5: an epoch lease under `to`'s epoch as this view knows it (`to`
        // checks it holds that epoch before serving), else a v1 lease.
        let epoch = self.epoch_view(range).and_then(|l| l.epoch(to));
        let term = epoch.map_or_else(
            || {
                LeaseTerm::Expiration(Timestamp::new(
                    start.wall.saturating_add(nanos(options.duration)),
                    0,
                ))
            },
            LeaseTerm::Epoch,
        );
        let next = Lease {
            holder: to,
            sequence: lease.sequence.saturating_add(1),
            start,
            term,
        };
        // From here on this replica proposes no command and serves no read under its lease,
        // whether the entry survives or not. A refused proposal changed nothing: the next
        // round of passes publishes the lease again.
        if let Some(index) = self.propose_lease(inner, range_id, &next, start)
            && let Some(range) = inner.ranges.get_mut(&range_id)
        {
            range.relinquished = Some(index);
        }
    }

    /// Has every poisoned range whose replica follows a known leader ask it for a snapshot, and
    /// every poisoned leader hand its leadership over so that it can ask in turn (module docs,
    /// "Failures"); returns whether one did now.
    fn request_snapshots(driver: &mut RaftDriver, ranges: &BTreeMap<u64, Range>) -> bool {
        let mut asked = false;
        for (&range_id, _) in ranges.iter().filter(|(_, r)| r.poisoned) {
            let Some(group) = driver.group_mut(range_id) else {
                continue;
            };
            if group.is_leader() {
                // PD-310 (b): a leader has nobody to ask, so it steps down first, to the voter
                // closest to its log. raft-rs aborts a transfer that does not complete within
                // an election timeout; the next idle round asks again. A group of one voter has
                // nobody to hand over to: the node reopens it.
                if group.transferring() {
                    continue;
                }
                let Some(to) = group.transfer_target() else {
                    continue;
                };
                match group.transfer_leader(to) {
                    // Another pass only for a transfer raft-rs took up: an ignored one must not
                    // make the idle loop spin.
                    Ok(()) if group.transferring() => {
                        info!(range_id, to, "poisoned leader hands its leadership over");
                        asked = true;
                    }
                    Ok(()) => {}
                    Err(e) => debug!(range_id, error = %e, "leadership transfer deferred"),
                }
                continue;
            }
            // A pending request is resent by raft-rs itself.
            if group.snapshot_requested() {
                continue;
            }
            match group.request_snapshot() {
                Ok(()) => {
                    info!(range_id, "poisoned range asked its leader for a snapshot");
                    asked = true;
                }
                // No leader yet, or a last entry of an older term: asked again next round.
                Err(e) => debug!(range_id, error = %e, "snapshot request deferred"),
            }
        }
        asked
    }

    /// Asks every range's group to purge what the truncation rule allows (module docs, "Log
    /// purge"); returns the number of requests refused by the TC-REP-007 check.
    fn plan_purges(&self, driver: &mut RaftDriver, ranges: &mut BTreeMap<u64, Range>) -> u64 {
        // Flushes run in seqno order and are recorded with their SSTs: every batch at or below
        // this seqno is durable in the engine.
        let flushed = self.engine.flushed_seqno();
        let mut violations = 0;
        for (&range_id, range) in ranges.iter_mut() {
            while let Some(&(index, seqno)) = range.unflushed.front() {
                if seqno > flushed {
                    break;
                }
                range.durable = index;
                range.unflushed.pop_front();
            }
            let Some(group) = driver.group_mut(range_id) else {
                continue;
            };
            if range.poisoned {
                continue;
            }
            let up_to = group.truncation_index(range.durable, range.retention);
            // TC-REP-007: never an entry that is unapplied here, or applied but not flushed
            // (a crash would bring the engine back before it with no log to replay it from).
            let refused = if up_to > range.durable || up_to > range.state.applied_index {
                Some(format!(
                    "up to {up_to} with {} durable and {} applied",
                    range.durable, range.state.applied_index
                ))
            } else {
                group.request_purge(up_to).err().map(|e| e.to_string())
            };
            if let Some(reason) = refused {
                error!(range_id, %reason, "log purge refused (TC-REP-007)");
                violations += 1;
            }
        }
        violations
    }

    fn check(inner: &Inner, range_id: u64) -> Result<(), ReplicaError> {
        let poisoned = inner.ranges.get(&range_id).is_some_and(|r| r.poisoned);
        if inner.failed || poisoned {
            return Err(ReplicaError::Poisoned { range_id });
        }
        Ok(())
    }

    /// Opens the replica of the single range of a store that is not split: the range holds the
    /// whole key space ([`RaftStore::open_range_with`] with [`RangeDescriptor::whole`]).
    ///
    /// # Errors
    /// As [`RaftStore::open_range_with`].
    pub fn open_range(&self, options: &RangeOptions) -> Result<(), ReplicaError> {
        self.open_range_with(options, RangeDescriptor::whole(options.range_id))
    }

    /// Opens the replica of the range `descriptor`: its applied state and configuration come
    /// from the engine (the bootstrap configuration for a new replica), its log from the
    /// store's log. A node opens every range of the pre-split this way
    /// ([`range_desc::init_descriptors`]); an open replays nothing by itself: the group hands
    /// out again the entries past the engine's applied state, range by range.
    ///
    /// # Errors
    /// Storage and corruption errors reading the engine; [`MvccError::InvalidArgument`] for a
    /// descriptor of another range than `options.range_id`, a second replica of the range, a
    /// range whose keys overlap those of a range the store holds, or options the group
    /// refuses.
    pub fn open_range_with(
        &self,
        options: &RangeOptions,
        descriptor: RangeDescriptor,
    ) -> Result<(), ReplicaError> {
        let range_id = options.range_id;
        if descriptor.range_id != range_id {
            return Err(MvccError::InvalidArgument(format!(
                "range {range_id}: opened with the descriptor of range {}",
                descriptor.range_id
            ))
            .into());
        }
        // A replica destroyed here is never opened again, whatever the engine still holds of
        // it (PD-741): its log and hard state may be gone, and a replica without them could
        // vote twice in one term. The destruction deletes its keys with the tombstone in one
        // durable batch, so this only finishes what an interrupted destruction left.
        if let Some(tombstone) = replica_tombstone::read(&self.engine, range_id)? {
            info!(range_id, ?tombstone, "destroyed replica not opened");
            self.layout.load(range_id, tombstone);
            self.destroy_stale(range_id)?;
            self.engine.flush().map_err(MvccError::from)?;
            let mut batch = LogBatch::new();
            batch.remove_group(range_id);
            self.log
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .write(&batch)
                .map_err(|e| ReplicaError::Log(e.into()))?;
            return Ok(());
        }
        // Two ranges over one key would each wipe it with their snapshots (raft_snapshot,
        // "Spans"). An empty bound is the end of the key space on its side. Checked and
        // reserved against the store-wide registry of descriptors (the ranges are spread over
        // the workers), released before the worker lock is taken (lock order, `workers`).
        let overlaps = |other: &RangeDescriptor| {
            (other.end.is_empty() || descriptor.start < other.end)
                && (descriptor.end.is_empty() || other.start < descriptor.end)
        };
        {
            let mut registry = locked(&self.snapshots.ranges);
            if let Some((other, newer)) = registry
                .iter()
                .find(|(id, d)| **id == range_id || overlaps(d))
                .map(|(id, d)| (*id, d.generation > descriptor.generation))
            {
                // A range a merge subsumed while this node was down, opened after the range
                // that replayed the merge (`admin` module, "Restart"): it is gone.
                if other != range_id && newer {
                    drop(registry);
                    info!(
                        range_id,
                        by = other,
                        "stale range not opened: it was merged"
                    );
                    return self.destroy_stale(range_id);
                }
                return Err(MvccError::InvalidArgument(format!(
                    "range {range_id}: the store already holds range {other} over these keys"
                ))
                .into());
            }
            registry.insert(range_id, descriptor.clone());
        }
        let mut inner = self.lock(range_id);
        let state = match self.open_group(&mut inner.driver, options) {
            Ok(state) => state,
            Err(e) => {
                locked(&self.snapshots.ranges).remove(&range_id);
                return Err(e);
            }
        };
        let range = self.new_range(state, options, descriptor);
        inner.ranges.insert(range_id, range);
        self.layout.record_applied(range_id, state.applied_index);
        self.settle(&mut inner);
        drop(inner);
        self.run_pending();
        Ok(())
    }

    /// The in-memory state of a range just opened on `state` (open, split).
    fn new_range(
        &self,
        state: RangeAppliedState,
        options: &RangeOptions,
        descriptor: RangeDescriptor,
    ) -> Range {
        let mut lag = LagHistory::default();
        lag.reset(&state);
        let mut range = Range {
            state,
            waiting: BTreeMap::new(),
            poisoned: false,
            unflushed: VecDeque::new(),
            // The engine has no WAL: what an open finds is in SSTs.
            durable: state.applied_index,
            retention: options.log_retention_entries,
            options: options.clone(),
            closed: false,
            descriptor,
            lag,
            lease: None,
            lease_pending: None,
            relinquished: None,
            closed_ts: None,
            closed_ts_proposed: Timestamp::MIN,
            floor: self.gc_floor(state.range_id),
            merge_floor: Timestamp::MIN,
            frozen: None,
            trigger_pending: None,
            uninit: false,
            quiet: 0,
            reported: 0,
            peer_applied: BTreeMap::new(),
        };
        range.reload_lease(&self.engine, &state);
        self.layout
            .set_frozen(state.range_id, range.frozen.is_some());
        range
    }

    /// The descriptors of the ranges this store holds a replica of, in range id order.
    #[must_use]
    pub fn descriptors(&self) -> Vec<RangeDescriptor> {
        // The registry holds exactly the ranges opened (a failed open is taken out again).
        locked(&self.snapshots.ranges).values().cloned().collect()
    }

    /// How many workers of this store hold a replica of `range_id`: at most one (PD-744; a
    /// second copy would publish the range's `serving` entry too). For checks and tests.
    #[must_use]
    pub fn replica_copies(&self, range_id: u64) -> u64 {
        self.sum_workers(|inner| u64::from(inner.ranges.contains_key(&range_id)))
    }

    /// The applied descriptor of `range_id`, if this store holds the range.
    #[must_use]
    pub fn descriptor(&self, range_id: u64) -> Option<RangeDescriptor> {
        locked(&self.snapshots.ranges).get(&range_id).cloned()
    }

    /// The range of this store that holds every key of `cmd`: the range to propose it to
    /// (routing on the node, replication.md §2 "Static multi-range placement").
    ///
    /// # Errors
    /// As [`range_desc::route`]: `RGN-2009` (`reason = multi_range`) for a command over more
    /// than one range, which is never cut into several proposals; `RGN-3003` for a key no
    /// range of the store holds.
    pub fn route(&self, cmd: &ReplicaCommand) -> Result<u64, ReplicaError> {
        range_desc::route(&self.descriptors(), cmd)
    }

    /// Opens the group of a range on the engine's applied state and configuration (the
    /// bootstrap configuration for a new replica), after making the log continue that state
    /// ([`RaftStore::reconcile_log`]); a group of one campaigns at once. Returns the applied
    /// state.
    fn open_group(
        &self,
        driver: &mut RaftDriver,
        options: &RangeOptions,
    ) -> Result<RangeAppliedState, ReplicaError> {
        let range_id = options.range_id;
        let mut state = read_applied_state(&self.engine, range_id)?;
        // A range a split created whose log this node holds but whose initial state, written
        // by the split in its left range, a crash took (the left range then skipped the split
        // by a snapshot): the log is kept (its entries and votes count for the group), the
        // range waits poisoned for a snapshot of its own (`admin` module, PD-546).
        let first = driver
            .log()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first_index(range_id);
        if state.applied_index == 0 && first == range_split::RIGHT_INITIAL_INDEX + 1 {
            let mut batch = rustegon_storage::WriteBatch::new();
            range_split::mark_needs_snapshot(&mut batch, range_id);
            self.engine.write(&batch).map_err(MvccError::from)?;
            state.applied_index = range_split::RIGHT_INITIAL_INDEX;
            state.applied_term = range_split::RIGHT_INITIAL_TERM;
            info!(
                range_id,
                "split range without its initial state waits for a snapshot"
            );
        }
        // What the engine already holds was applied in an earlier run.
        merge_hlc(self.hlc.as_deref(), &state);
        let membership =
            read_membership(&self.engine, range_id)?.unwrap_or_else(|| options.bootstrap.clone());
        // A group of one cannot wait for a vote: it leads at once.
        let alone = membership.voters == [options.replica_id] && membership.learners.is_empty();
        Self::reconcile_log(driver, &state)?;
        driver
            .open_group(GroupOptions {
                group: range_id,
                replica: options.replica_id,
                membership,
                applied: state.applied_index,
                election_ticks: options.election_ticks,
                heartbeat_ticks: options.heartbeat_ticks,
                election_jitter_ticks: options.election_jitter_ticks,
                max_inflight_bytes: self.max_inflight_bytes,
            })
            .map_err(|e| group_error(range_id, e))?;
        if alone && let Some(group) = driver.group_mut(range_id) {
            group.campaign().map_err(|e| group_error(range_id, e))?;
        }
        Ok(state)
    }

    /// Opens again the groups the driver closed after a failed snapshot install (PD-310 (c);
    /// module docs, "Failures"), as a node open would, without touching the other ranges.
    ///
    /// Why this is safe: the failed group's half cycle was not written, so its log is what it
    /// was before the snapshot; the engine holds either its old state (the ingest is atomic and
    /// failed) or the complete snapshot (the ingest succeeded, a later check failed), which
    /// `reconcile_log` completes with the log half exactly as after a crash between the two.
    /// The new raft-rs instance starts from the engine's applied index, so it hands out again
    /// every entry the closed one had skipped. What the engine holds unflushed stays tracked
    /// unless the engine moved to a snapshot (an ingest flushes and is durable at once).
    ///
    /// # Errors
    /// Reading the engine, the log repair or the open failed: the store must be reopened.
    fn reopen_closed(
        &self,
        driver: &mut RaftDriver,
        ranges: &mut BTreeMap<u64, Range>,
    ) -> Result<(), ReplicaError> {
        for (&range_id, range) in ranges.iter_mut().filter(|(_, r)| r.closed) {
            let state = self.open_group(driver, &range.options)?;
            if state.applied_index != range.state.applied_index {
                range.unflushed.clear();
                range.durable = state.applied_index;
                range.cover_waiters(state);
                range.lag.reset(&state);
            }
            range.state = state;
            // A replica created for a leader's message stays poisoned until a snapshot
            // installs (PD-670).
            range.poisoned = range.uninit;
            range.closed = false;
            range.reload_lease(&self.engine, &state);
            self.layout.set_frozen(range_id, range.frozen.is_some());
            self.installs_failed.fetch_add(1, Ordering::Relaxed);
            info!(
                range_id,
                applied = state.applied_index,
                "range reopened after a failed snapshot install"
            );
        }
        Ok(())
    }

    /// Makes the log continue the engine's applied state before the group opens on it.
    ///
    /// * A log purged past the applied index (`first_index > applied + 1`) would leave entries
    ///   that are neither in the engine nor in the log: refused as corruption. The purge rule
    ///   (TC-REP-007) keeps this from happening.
    /// * A log that does not hold the applied entry `(applied_index, applied_term)` is the trace
    ///   of a snapshot whose installation crashed between the engine's ingest (durable, atomic)
    ///   and the log write that follows it (`raft_snapshot` module docs): the log half is done
    ///   now, replacing the log by an empty one positioned after the snapshot. Nothing applied
    ///   is lost: everything up to the applied index is in the engine. Nothing acknowledged is
    ///   lost: the applied entry is committed, so by Log Matching a log that holds another term
    ///   at its index (or ends before it) holds no entry after it that a quorum may have
    ///   committed — any such entry would have been appended by a leader whose log holds the
    ///   committed entry at that index (Leader Completeness). Apart from snapshots, the engine
    ///   never runs ahead of the log: an entry is applied only once it is durable there.
    fn reconcile_log(driver: &RaftDriver, state: &RangeAppliedState) -> Result<(), ReplicaError> {
        let range_id = state.range_id;
        let mut log = driver.log().lock().unwrap_or_else(PoisonError::into_inner);
        let first = log.first_index(range_id);
        if state.applied_index.saturating_add(1) < first {
            return Err(MvccError::Corruption(format!(
                "range {range_id}: the log was purged up to {} past the applied index {} \
                 (TC-REP-007)",
                first - 1,
                state.applied_index
            ))
            .into());
        }
        let holds = state.applied_index <= log.last_index(range_id)
            && log.term(range_id, state.applied_index).ok() == Some(state.applied_term);
        if state.applied_index == 0 || holds {
            return Ok(());
        }
        let mut batch = LogBatch::new();
        batch.install_snapshot(range_id, state.applied_index, state.applied_term);
        log.write(&batch).map_err(|e| ReplicaError::Log(e.into()))?;
        info!(
            range_id,
            applied = state.applied_index,
            "finished the log half of an interrupted snapshot installation"
        );
        Ok(())
    }

    /// Advances every group's logical clock by one tick, worker after worker (tests and the
    /// simulator; the node's ticker ticks each worker on its own, [`run_ticker`]).
    pub fn tick(&self) {
        for worker in 0..self.workers.len() {
            self.tick_worker(worker);
        }
    }

    /// Advances the logical clock of the groups of one worker by one tick, maintains their
    /// leases and runs that worker's passes. Out-of-range workers do nothing.
    pub fn tick_worker(&self, worker: usize) {
        if worker >= self.workers.len() {
            return;
        }
        let mut inner = self.lock_worker(worker);
        for range in inner.ranges.values_mut() {
            range.quiet = range.quiet.saturating_add(1);
        }
        if let Err(e) = inner.driver.tick() {
            error!(error = %e, "raft tick failed; the store must be reopened");
            inner.failed = true;
            let _ = self.failure.set(format!("raft tick failed: {e}"));
        }
        let spans = self.engine.corrupt_spans().unwrap_or_else(|e| {
            error!(error = %e, "reading the record of corrupt blocks failed");
            Vec::new()
        });
        self.quarantine(&mut inner, &spans);
        self.maintain_leases(&mut inner);
        self.settle(&mut inner);
        drop(inner);
        self.run_pending();
        if worker == 0 && !spans.is_empty() {
            self.give_up_unowned();
        }
    }

    /// Takes every range of the worker whose keys may be in a corrupt block out of service
    /// (NFR-REL-003, ADR-052): poisoned, it serves nothing and asks its leader for a snapshot,
    /// as after a failed apply (module docs, "Failures"). A range with one voter has nowhere
    /// to rebuild from: its reads of the block go on failing with `RGN-5002`.
    fn quarantine(&self, inner: &mut Inner, spans: &[CorruptSpan]) {
        if spans.is_empty() {
            return;
        }
        for (&range_id, range) in &mut inner.ranges {
            let voters = inner
                .driver
                .group(range_id)
                .map_or(0, |g| g.membership().voters.len());
            if range.poisoned || range.uninit || voters < 2 {
                continue;
            }
            let Some(Ok(owned)) = self.descriptor(range_id).map(|d| d.spans()) else {
                continue;
            };
            let hit = spans.iter().find(|s| {
                owned
                    .iter()
                    .any(|(start, end)| s.start < *end && *start < s.end)
            });
            if let Some(block) = hit {
                error!(
                    range_id,
                    file = block.file,
                    offset = block.offset,
                    "corrupt block: the replica leaves service and rebuilds from its leader"
                );
                range.poisoned = true;
            }
        }
    }

    /// Declares the keys of corrupt blocks that no range of this store owns as nobody's
    /// (ADR-052): leftovers between two ranges, which no snapshot would ever cover.
    ///
    /// The owners are the persisted descriptors, written in one batch with the data they
    /// describe (split, snapshot install), and read after `seqno`: a range that owned a key at
    /// `seqno` is among them, or was removed with its keys since.
    fn give_up_unowned(&self) {
        let seqno = self.engine.last_seqno();
        let given_up = || -> Result<(), ReplicaError> {
            let descriptors = range_desc::read_descriptors(&self.engine)?;
            if descriptors.is_empty() {
                return Ok(());
            }
            for span in self.engine.corrupt_spans().map_err(MvccError::from)? {
                for (start, end) in unowned(&(span.start, span.end), &descriptors)? {
                    let part = CorruptSpan { start, end, ..span };
                    self.engine.disown(&part, seqno);
                }
            }
            Ok(())
        };
        if let Err(e) = given_up() {
            error!(error = %e, "corrupt block: its owners are unknown, nothing is given up");
        }
    }

    /// Ranges of this store out of service after a failure, waiting for a snapshot (metric
    /// `rustegon_ranges_quarantined`); not the new replicas waiting for their first one.
    #[must_use]
    pub fn quarantined_ranges(&self) -> u64 {
        self.sum_workers(|inner| {
            inner
                .ranges
                .values()
                .filter(|r| r.poisoned && !r.uninit)
                .count() as u64
        })
    }

    /// Delivers a peer's message.
    pub fn step(&self, range_id: u64, message: PeerMessage) {
        self.step_all(vec![(range_id, message)]);
    }

    /// Delivers messages of a peer in their order (the transport calls this): those of one
    /// worker share a round of passes, hence a log sync (PD-812, replication.md §2 "Group
    /// commit"). Nothing is answered before that sync, as for a single message.
    pub fn step_all(&self, mut messages: Vec<(u64, PeerMessage)>) {
        while let Some((first, _)) = messages.first() {
            let worker = self.worker_of(*first);
            let mut later = Vec::new();
            let mut inner = self.lock_worker(worker);
            for (range_id, message) in messages {
                // A split among the messages before may be about to open the range, on this
                // worker; a snapshot replaces what they appended.
                let alone = message.is_snapshot();
                if alone || !inner.ranges.contains_key(&range_id) {
                    self.settle(&mut inner);
                }
                if self.worker_of(range_id) != worker {
                    later.push((range_id, message));
                    continue;
                }
                self.take(&mut inner, range_id, message);
                if alone {
                    self.settle(&mut inner);
                }
            }
            self.settle(&mut inner);
            drop(inner);
            self.run_pending();
            messages = later;
        }
    }

    /// Hands `message` to its group, whose work the caller settles.
    fn take(&self, inner: &mut Inner, range_id: u64, message: PeerMessage) {
        if self.lacks_space_for(&message) {
            return;
        }
        self.create_for(inner, range_id, &message);
        Self::heard(inner, range_id, &message);
        if message.is_vote_request() && Self::withholds_votes(inner, range_id) {
            debug!(
                range_id,
                from = message.from(),
                "vote request to an empty replica dropped (PD-742)"
            );
        } else if let Err(e) = inner.driver.step(range_id, message) {
            // A message this replica cannot take says nothing about its own state.
            error!(range_id, error = %e, "raft message refused");
        }
    }

    /// Whether `message` is dropped because the volume is almost full (NFR-REL-004, ADR-054
    /// point 4): the replica falls behind, as if the network had lost the message, instead of
    /// failing on a full disk. Nothing was acknowledged, so the leader sends it again; the
    /// heartbeats still taken keep this node from campaigning.
    fn lacks_space_for(&self, message: &PeerMessage) -> bool {
        message.carries_data() && !self.takes_data()
    }

    /// Whether this store takes log entries and snapshots from its leaders.
    #[must_use]
    pub fn takes_data(&self) -> bool {
        self.engine.disk_space() < rustegon_storage::DiskSpace::Critical
    }

    /// Whether the replica of `range_id` is one created for a leader's message that holds no
    /// entry yet (PD-742): it grants no vote and no pre-vote until its first snapshot.
    ///
    /// Why: replica ids are node ids, so a configuration from before this node's removal
    /// still names the new, empty replica. Its empty log is never more up to date than a
    /// candidate's, so a candidate of that stale configuration whose log lacks the removal
    /// (a node left behind) would win its vote and, with it, a majority the removal no longer
    /// allows, then overwrite committed entries (rebalance-faults seed 0x4f: range 1000,
    /// index 85, committed in term 29 and again in term 30). Nothing is lost by refusing: a
    /// replica is added as a learner and promoted only once caught up, so a voter of the
    /// current configuration is never in this state.
    fn withholds_votes(inner: &Inner, range_id: u64) -> bool {
        inner.ranges.get(&range_id).is_some_and(|r| r.uninit)
            && inner
                .driver
                .log()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last_index(range_id)
                == 0
    }

    /// Delivers a snapshot message stepped without its data, which `data` holds (the
    /// transport's staging file, read as plaintext; PD-296): an install reads the payload from
    /// it as it goes instead of from memory. `data` is dropped before this returns, whether
    /// raft-rs installed the snapshot or refused it (stale, say): the step and every pass it
    /// causes run here, under the lock.
    pub fn step_staged(&self, range_id: u64, message: PeerMessage, data: Arc<dyn File>) {
        if self.lacks_space_for(&message) {
            return;
        }
        let Some((head, _)) = message.snapshot_parts() else {
            error!(range_id, "staged data for a message that is not a snapshot");
            return;
        };
        let mut inner = self.lock(range_id);
        self.create_for(&mut inner, range_id, &message);
        Self::heard(&mut inner, range_id, &message);
        inner.staged.insert(
            range_id,
            Staged {
                index: head.index,
                term: head.snapshot_term,
                data,
            },
        );
        if let Err(e) = inner.driver.step(range_id, message) {
            error!(range_id, error = %e, "raft message refused");
        }
        self.settle(&mut inner);
        inner.staged.remove(&range_id);
        drop(inner);
        self.run_pending();
    }

    /// Proposes `cmd` on this node's replica of `range_id` (module docs, "Proposals").
    ///
    /// # Errors
    /// [`MvccError::InvalidArgument`] for a command that cannot be logged or a range the store
    /// does not hold, `RGN-3003` for a command with a key outside the range (nothing happened);
    /// [`ReplicaError::NotLeader`]; [`ReplicaError::Poisoned`].
    pub fn start(&self, range_id: u64, cmd: &ReplicaCommand) -> Result<Ticket, ReplicaError> {
        self.start_in_term(range_id, cmd, None)
    }

    /// As [`RaftStore::start`], and refused ([`ReplicaError::NotLeader`]) unless the group is
    /// still in `term` (`None`: no check). The proposer passes the term of
    /// [`RaftStore::fence_term`] taken before it evaluated `cmd`: a leader change in between
    /// (even back to this node) may have applied entries the evaluation did not see.
    ///
    /// # Errors
    /// As [`RaftStore::start`].
    pub fn start_in_term(
        &self,
        range_id: u64,
        cmd: &ReplicaCommand,
        term: Option<u64>,
    ) -> Result<Ticket, ReplicaError> {
        let payload = cmd.encode()?;
        let mut inner = self.lock(range_id);
        Self::check(&inner, range_id)?;
        let unknown = || admin::gone(range_id);
        let range = inner.ranges.get(&range_id).ok_or_else(unknown)?;
        // Before anything is logged (module docs, "Several ranges"). The whole key space has
        // no other range to leak into.
        if !range.descriptor.is_whole() && !range.descriptor.holds(cmd) {
            return Err(range_split::mismatch(
                &range.descriptor,
                "the command holds a key outside the range",
            ));
        }
        // A range frozen for a merge takes no more writes (`range_split`).
        if range.frozen.is_some() {
            return Err(range_split::mismatch(
                &range.descriptor,
                "the range is being merged into its left neighbour",
            ));
        }
        self.propose_in_term(&mut inner, range_id, payload, term)
    }

    /// Publishes `closed` as the range's closed timestamp (module docs, "Closed timestamps";
    /// replication.md §5): proposes the command of [`closed_ts::command`] as
    /// [`RaftStore::start_in_term`] does, once the conditions that keep the promise across
    /// lease changes hold. `closed` must come from this node's evaluator of the range
    /// (`RangeEvaluator::closed_bound`), after the fence that gave `term`. `Ok(None)`:
    /// nothing to publish, the store runs without leases or `closed` is not above the closed
    /// timestamp this replica applied or proposed already. The entry is written by the next
    /// round of passes of the range's worker: the ranges of a node publish with one log write.
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] unless this replica leads in `term` with its own term
    /// applied and holds the applied lease, not given away, with `closed` below its
    /// expiration; [`MvccError::InvalidArgument`] for `closed` above this node's HLC (a promise
    /// about writes it has not fenced yet); as [`RaftStore::start`].
    pub fn start_closed(
        &self,
        range_id: u64,
        closed: Timestamp,
        term: Option<u64>,
    ) -> Result<Option<Ticket>, ReplicaError> {
        self.start_closed_at(range_id, closed, term, None)
    }

    /// [`RaftStore::start_closed`] for a bound computed over the span of descriptor
    /// `generation` (per-range closed timestamps, PD-578 (a), PD-580): `Ok(None)` once the range
    /// split or merged since, or while a split or merge of it is in flight. Why: a bound is
    /// the minimum over the intents of the span it was computed for; applied after a merge it
    /// would also promise the keys the merge brought in, whose intents it never saw. A split
    /// or merge proposed before this entry applies before it, so neither may be pending.
    ///
    /// # Errors
    /// As [`RaftStore::start_closed`].
    pub fn start_closed_at(
        &self,
        range_id: u64,
        closed: Timestamp,
        term: Option<u64>,
        generation: Option<u64>,
    ) -> Result<Option<Ticket>, ReplicaError> {
        let Some(hlc) = self.hlc.as_ref().filter(|_| self.leases.is_some()) else {
            return Ok(None);
        };
        let now = hlc.now();
        if closed > now {
            return Err(MvccError::InvalidArgument(format!(
                "range {range_id}: closed timestamp {closed:?} above the clock {now:?}"
            ))
            .into());
        }
        let mut inner = self.lock(range_id);
        Self::check(&inner, range_id)?;
        let unknown = || admin::gone(range_id);
        let range = inner.ranges.get(&range_id).ok_or_else(unknown)?;
        let group = inner.driver.group(range_id).ok_or_else(unknown)?;
        // Leading with its own term applied, it applied every closed timestamp before its own
        // (the floor below); a take-over starts at or above the expiration (module docs, 5.).
        let leads = group.is_leader()
            && range.state.applied_term == group.term()
            && term.is_none_or(|t| t == group.term());
        // A frozen range writes nothing more: its closed timestamp is final, the merge carries
        // it over (`range_split`).
        if range.frozen.is_some() {
            return Ok(None);
        }
        // A trigger this replica proposed that is not applied yet (whether or not its proposer
        // still waits for it) is ahead of this entry in the log.
        let trigger_pending = range
            .trigger_pending
            .is_some_and(|t| t.index > range.state.applied_index);
        if trigger_pending || generation.is_some_and(|g| g != range.descriptor.generation) {
            return Ok(None);
        }
        let until = range
            .lease
            .map_or(0, |l| self.lease_until(range.options.replica_id, &l));
        if !leads || !range.holds_lease() || closed >= Timestamp::new(until, 0) {
            let leader = group.leader();
            return Err(ReplicaError::NotLeader { range_id, leader });
        }
        let floor = range
            .closed_ts
            .map_or(Timestamp::MIN, |(ts, _)| ts)
            .max(range.closed_ts_proposed);
        if closed <= floor {
            return Ok(None);
        }
        let payload = closed_ts::command(range_id, closed, now).encode()?;
        // Not settled: the entry leaves with the next round of passes of the worker, whoever
        // runs it, as a stepped message would; `settle_through` runs one (PD-824 (b)).
        let ticket = self.append_in_term(&mut inner, range_id, payload, term)?;
        if let Some(range) = inner.ranges.get_mut(&range_id) {
            range.closed_ts_proposed = closed;
        }
        Ok(Some(ticket))
    }

    /// The closed timestamp of the range as this replica applied it, with an index at or after
    /// the entry that published it: a read at or below it sees every write it can ever see
    /// (replication.md §5). `None` when none was published, or the store does not hold the
    /// range.
    #[must_use]
    pub fn closed_timestamp(&self, range_id: u64) -> Option<(Timestamp, u64)> {
        self.lock(range_id)
            .ranges
            .get(&range_id)
            .and_then(|r| r.closed_ts)
    }

    /// Broken closed-timestamp promises seen by this store while applying (module docs,
    /// "Closed timestamps"; TC-REP-006): 0 unless the rules are broken.
    #[must_use]
    pub fn closed_violations(&self) -> u64 {
        self.sum_workers(|inner| inner.closed_violations)
    }

    /// The common half of [`RaftStore::start_in_term`] and [`RaftStore::start_closed`], with
    /// the store locked.
    fn propose_in_term(
        &self,
        inner: &mut Inner,
        range_id: u64,
        payload: Vec<u8>,
        term: Option<u64>,
    ) -> Result<Ticket, ReplicaError> {
        let ticket = self.append_in_term(inner, range_id, payload, term)?;
        self.settle(inner);
        let node = inner
            .ranges
            .get(&range_id)
            .map_or(0, |r| r.options.replica_id);
        // Fault point (PD-490): the node dies once the entry is in its log, before the
        // proposer learns anything: the outcome is unknown to it.
        if fault_point!("cluster.propose.after_append", node).is_crash() {
            return Err(outcome_unknown(format!(
                "range {range_id}: node {node} crashed after logging index {}",
                ticket.index
            )));
        }
        Ok(ticket)
    }

    /// Runs the passes that write the entry of `ticket` to the log, unless another thread's did.
    fn settle_through(&self, ticket: &Ticket) {
        let mut inner = self.lock(ticket.range_id);
        let last = locked(inner.driver.log()).last_index(ticket.range_id);
        if last < ticket.index {
            self.settle(&mut inner);
        }
    }

    /// [`RaftStore::propose_in_term`] up to the group's own log; the caller settles.
    fn append_in_term(
        &self,
        inner: &mut Inner,
        range_id: u64,
        payload: Vec<u8>,
        term: Option<u64>,
    ) -> Result<Ticket, ReplicaError> {
        let unknown = || admin::gone(range_id);
        let range = inner.ranges.get(&range_id).ok_or_else(unknown)?;
        let applied_term = range.state.applied_term;
        // Leases (module docs, 1.): only the holder of the applied lease proposes commands,
        // and not after it proposed to give the lease away.
        let no_lease = self.leases.is_some() && !range.holds_lease();
        let group = inner.driver.group_mut(range_id).ok_or_else(unknown)?;
        // PD-271: a new leader may still hold unapplied entries of earlier leaders (a commit
        // whose proposer saw RGN-2006, say). A command evaluated before they apply would be
        // ordered after them in the log yet blind to them, so it is refused until the leader
        // applied an entry of its own term, which comes after all of them.
        let moved = term.is_some_and(|t| t != group.term());
        if (group.is_leader() && applied_term != group.term()) || moved || no_lease {
            return Err(ReplicaError::NotLeader {
                range_id,
                leader: group.leader(),
            });
        }
        let (index, term) = group
            .propose(payload)
            .map_err(|e| group_error(range_id, e))?;
        self.proposals.fetch_add(1, Ordering::Relaxed);
        let range = inner.ranges.get_mut(&range_id).ok_or_else(unknown)?;
        // An older ticket for this index (its entry was dropped) now sees this entry's term.
        range.waiting.insert(index, Slot::Pending);
        Ok(Ticket {
            range_id,
            index,
            term,
        })
    }

    fn outcome(
        inner: &mut Inner,
        ticket: &Ticket,
    ) -> Option<Result<RangeAppliedState, ReplicaError>> {
        let range_id = ticket.range_id;
        if let Err(e) = Self::check(inner, range_id) {
            return Some(Err(e));
        }
        let not_leader = |leader| Some(Err(ReplicaError::NotLeader { range_id, leader }));
        let Some(group) = inner.driver.group(range_id) else {
            // The replica applied its own removal and was destroyed.
            return not_leader(None);
        };
        let (leader, term) = (group.leader(), group.term());
        // A range destroyed by a merge answers its waiters (`admin` module).
        let Some(range) = inner.ranges.get_mut(&range_id) else {
            return not_leader(None);
        };
        match range.waiting.get(&ticket.index).copied() {
            Some(Slot::Covered) => {
                range.waiting.remove(&ticket.index);
                Some(Err(outcome_unknown(format!(
                    "range {range_id}: a snapshot replaced the log at index {} before this \
                     proposal's outcome was known; outcome unknown",
                    ticket.index
                ))))
            }
            Some(Slot::Applied(state)) => {
                range.waiting.remove(&ticket.index);
                if state.applied_term == ticket.term {
                    Some(Ok(state))
                } else {
                    not_leader(leader)
                }
            }
            Some(Slot::Pending) => {
                // After a term change the entry may have been cut off the log: nothing will
                // ever be applied at its index until the log grows back to it.
                let last = inner
                    .driver
                    .log()
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .last_index(range_id);
                if term != ticket.term && ticket.index > last {
                    range.waiting.remove(&ticket.index);
                    not_leader(leader)
                } else {
                    None
                }
            }
            None => Some(Err(MvccError::InvalidArgument(format!(
                "range {range_id}: no proposal waits at index {}",
                ticket.index
            ))
            .into())),
        }
    }

    /// The outcome of a proposal, if it is known yet; a known outcome is returned once.
    #[must_use]
    pub fn poll(&self, ticket: &Ticket) -> Option<Result<RangeAppliedState, ReplicaError>> {
        Self::outcome(&mut self.lock(ticket.range_id), ticket)
    }

    /// Blocks until the outcome of a proposal is known.
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] when a leader change dropped the command;
    /// [`ReplicaError::Poisoned`].
    pub fn wait(&self, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError> {
        let worker = &self.workers[self.worker_of(ticket.range_id)];
        let mut inner = self.lock(ticket.range_id);
        loop {
            if let Some(outcome) = Self::outcome(&mut inner, ticket) {
                return outcome;
            }
            inner = worker
                .progressed
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// As [`RaftStore::wait`], but gives up at `deadline` (on `clock`'s monotonic time): the
    /// proposal is then forgotten and its outcome is unknown (`RGN-3002`, not retryable; a
    /// commit proposal answers `RGN-2006` at the transaction layer). This bounds the wait on a
    /// leader that lost its quorum for good (module docs, "Proposals"): it steps down but keeps
    /// its term, so nothing would ever decide the proposal (replication.md §2 "Raft replica").
    ///
    /// # Errors
    /// As [`RaftStore::wait`]; the outcome-unknown error above at the deadline.
    pub fn wait_until(
        &self,
        ticket: &Ticket,
        clock: &dyn Clock,
        deadline: Duration,
    ) -> Result<RangeAppliedState, ReplicaError> {
        let worker = &self.workers[self.worker_of(ticket.range_id)];
        let mut inner = self.lock(ticket.range_id);
        loop {
            if let Some(outcome) = Self::outcome(&mut inner, ticket) {
                return outcome;
            }
            let now = clock.monotonic();
            if now >= deadline {
                if let Some(range) = inner.ranges.get_mut(&ticket.range_id) {
                    range.waiting.remove(&ticket.index);
                }
                // Before the caller gives its latch back: whoever evaluates next must see it.
                // The furthest one: once it is decided, so are those before it.
                locked(&self.undecided)
                    .entry(ticket.range_id)
                    .and_modify(|t| {
                        if (t.term, t.index) < (ticket.term, ticket.index) {
                            *t = *ticket;
                        }
                    })
                    .or_insert(*ticket);
                self.any_undecided.store(true, Ordering::SeqCst);
                return Err(outcome_unknown(format!(
                    "range {}: no outcome for the proposal at index {} before the deadline; \
                     outcome unknown",
                    ticket.range_id, ticket.index
                )));
            }
            // The condition variable sleeps in real time; the slice bound keeps a simulated
            // clock's deadline honoured too (every round of passes also wakes the waiters).
            let slice = deadline.saturating_sub(now).min(WAIT_SLICE);
            inner = worker
                .progressed
                .wait_timeout(inner, slice)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Waits until the last proposal of the range that ended at its deadline
    /// ([`RaftStore::wait_until`]) is decided, at most until `deadline` on `clock`: `false` when it
    /// still is not (PD-830). It is decided once this replica applied its index, which covers every
    /// earlier one too, or once the replica no longer leads in the term of the proposal: then it
    /// serves nothing, and if it leads again it serves only after an entry of its new term, which
    /// comes after everything the old term left in the log (PD-271). A leader cut off from its
    /// quorum steps down (check-quorum), so without a deadline the wait ends too.
    pub fn await_decided(
        &self,
        range_id: u64,
        clock: &dyn Clock,
        deadline: Option<Duration>,
    ) -> bool {
        if !self.any_undecided.load(Ordering::SeqCst) {
            return true;
        }
        let worker = &self.workers[self.worker_of(range_id)];
        let mut inner = self.lock(range_id);
        loop {
            let mut undecided = locked(&self.undecided);
            let Some(ticket) = undecided.get(&range_id).copied() else {
                return true;
            };
            let leads = inner
                .driver
                .group(range_id)
                .is_some_and(|g| g.is_leader() && g.term() == ticket.term);
            let applied = inner
                .ranges
                .get(&range_id)
                .is_none_or(|r| r.poisoned || r.state.applied_index >= ticket.index);
            if inner.failed || !leads || applied {
                undecided.remove(&range_id);
                self.any_undecided
                    .store(!undecided.is_empty(), Ordering::SeqCst);
                return true;
            }
            drop(undecided);
            let left = deadline.map_or(WAIT_SLICE, |d| d.saturating_sub(clock.monotonic()));
            if left.is_zero() {
                return false;
            }
            inner = worker
                .progressed
                .wait_timeout(inner, left.min(WAIT_SLICE))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Blocks until a round of passes of the first worker made progress, at most `slice`
    /// (real time): how a blocking caller lets the store run between two looks at it.
    pub fn wait_progress(&self, slice: Duration) {
        let Some(worker) = self.workers.first() else {
            return;
        };
        let inner = self.lock(crate::range_desc::FIRST_RANGE_ID);
        let _ = worker
            .progressed
            .wait_timeout(inner, slice)
            .unwrap_or_else(PoisonError::into_inner);
    }

    /// As [`RaftStore::wait`], but instead of sleeping until another thread makes progress it
    /// calls `idle` (with the store unlocked) between two looks at the outcome. For a
    /// single-threaded simulation, whose `idle` ticks the stores and delivers their messages.
    ///
    /// # Errors
    /// As [`RaftStore::wait`].
    pub fn wait_with(
        &self,
        ticket: &Ticket,
        idle: &dyn Fn(),
    ) -> Result<RangeAppliedState, ReplicaError> {
        loop {
            if let Some(outcome) = self.poll(ticket) {
                return outcome;
            }
            idle();
        }
    }

    /// Asks this node's replica, the leader, to hand the leadership of the range to replica
    /// `to` (replication.md §9).
    ///
    /// # Errors
    /// As [`RaftStore::start`].
    pub fn transfer_leader(&self, range_id: u64, to: u64) -> Result<(), ReplicaError> {
        let mut inner = self.lock(range_id);
        Self::check(&inner, range_id)?;
        // The lease entry is appended before raft-rs starts the transfer (it drops proposals
        // from then on) and reaches `to` before `to` may campaign.
        self.hand_lease_over(&mut inner, range_id, to);
        let group = inner
            .driver
            .group_mut(range_id)
            .ok_or_else(|| MvccError::InvalidArgument(format!("no replica of range {range_id}")))?;
        let asked = group
            .transfer_leader(to)
            .map_err(|e| group_error(range_id, e));
        self.settle(&mut inner);
        asked
    }

    /// Moves the range's lease, and its leadership with it, from this replica to voter `to`
    /// (FR-MM-002, PD-521; replication.md §4 "Transfer with a leader transfer", "Lease
    /// balancing"). Unlike [`RaftStore::transfer_leader`], which hands the leadership over
    /// whatever the lease does, this refuses unless the move can complete at once:
    ///
    /// - this replica serves the range now (leads with its own term applied, holds a lease
    ///   valid by its clock, did not give it away): only the holder may end its own lease
    ///   early, which is what keeps two valid leases from overlapping;
    /// - `to` is another voter of the configuration this replica applied;
    /// - no lease proposal, leader transfer or replica change of the range is in flight (one
    ///   change at a time, as for the lease itself; a pending replica change may remove `to`,
    ///   PD-730);
    /// - `to` is *ready*: heard from within the last election timeout and its log matches the
    ///   leader's at least up to the applied index. A target that is down or far behind would
    ///   receive a lease it cannot use, and the range would serve nothing until that lease
    ///   expired (`lease_duration + max_clock_offset`).
    ///
    /// The lease entry is proposed before raft-rs is asked for the leader transfer, and this
    /// replica stops serving before it is proposed (`hand_lease_over`). `Ok` means the
    /// transfer was started; it is complete once `to` serves ([`RaftStore::serves`] on `to`,
    /// [`RaftStore::leaseholder`] here naming `to`).
    ///
    /// # Errors
    /// `RGN-3001` with `leader` (the known holder or leader) when this replica does not serve
    /// the range; `RGN-1001` (`field = target_node`) for a target that is not another voter;
    /// `RGN-3002` (`reason = lease_change_pending` or `target_not_ready`, retryable) for the
    /// last two conditions, and (`reason = merge_in_progress`) for a range frozen for a merge
    /// unless `to` holds the range it merges into (PD-591); `RGN-2009` (`reason = no_leases`) on a store without leases;
    /// `RGN-1030` for a range this node does not hold; `RGN-5001` for a failed store.
    pub fn transfer_lease(&self, range_id: u64, to: u64) -> Result<(), Error> {
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                "this store runs without leases: there is no lease to transfer",
            )
            .with_detail("reason", "no_leases"));
        };
        if self.clock_fenced() {
            return Err(Self::not_serving(range_id, None));
        }
        // Read before this range's worker lock (one worker lock at a time): the left range a
        // frozen range merges into, and that range's holder.
        let partner = self
            .frozen_into(range_id)
            .map(|left| (left, self.leaseholder(left)));
        let mut inner = self.lock(range_id);
        Self::check(&inner, range_id).map_err(Error::from)?;
        // The last lease proposal may have applied since the last tick looked.
        let pending = Self::lease_proposal_pending(&mut inner, range_id);
        let (Some(range), Some(group)) =
            (inner.ranges.get(&range_id), inner.driver.group(range_id))
        else {
            return Err(Error::new(
                ErrorCode::NotFound,
                format!("this node holds no replica of range {range_id}"),
            )
            .with_detail("resource", format!("range:{range_id}")));
        };
        let me = range.options.replica_id;
        let valid = |lease: &Lease| {
            hlc.now()
                .wall
                .saturating_add(nanos(options.max_clock_offset))
                < self.lease_until(me, lease)
        };
        let serving = group.is_leader()
            && range.state.applied_term == group.term()
            && range.holds_lease()
            && range.lease.is_some_and(|l| valid(&l));
        if !serving {
            let hint = range
                .lease
                .filter(|l| l.holder != me && valid(l))
                .map(|l| l.holder)
                .or_else(|| group.leader().filter(|l| *l != me));
            return Err(Self::not_serving(range_id, hint));
        }
        if to == me || !group.membership().voters.contains(&to) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "node {to} cannot take the lease of range {range_id}: the target must be \
                     another voter of the range (voters: {:?})",
                    group.membership().voters
                ),
            )
            .with_detail("field", "target_node"));
        }
        Self::frozen_lease_target(range_id, range.frozen, partner, to)?;
        if pending || range.lease_pending.is_some() || group.transferring() || range.poisoned {
            return Err(Error::new(
                ErrorCode::Unavailable,
                format!("a lease or leadership change of range {range_id} is in flight; retry"),
            )
            .with_detail("reason", "lease_change_pending"));
        }
        let ready = group
            .follower_progress(to)
            .is_some_and(|(matched, active)| active && matched >= range.state.applied_index);
        if !ready {
            return Err(Error::new(
                ErrorCode::Unavailable,
                format!(
                    "node {to} is not ready to take the lease of range {range_id} (not heard \
                     from recently, or behind the leader's log); retry"
                ),
            )
            .with_detail("reason", "target_not_ready"));
        }
        self.hand_lease_over(&mut inner, range_id, to);
        // `hand_lease_over` checked the same conditions under this lock, so the entry was
        // proposed unless raft-rs refused it; then nothing changed and the caller may retry.
        if inner
            .ranges
            .get(&range_id)
            .is_none_or(|r| r.relinquished.is_none())
        {
            return Err(Error::new(
                ErrorCode::Unavailable,
                format!("the lease entry of range {range_id} was not accepted; retry"),
            )
            .with_detail("reason", "lease_change_pending"));
        }
        let group = inner
            .driver
            .group_mut(range_id)
            .ok_or_else(|| Error::new(ErrorCode::Internal, "the range's group vanished"))?;
        // A refused leader transfer leaves the lease entry in the log: `to` then serves once
        // it leads, or the lease expires and whoever leads takes a fresh one (§4 "Transfer").
        let asked = group
            .transfer_leader(to)
            .map_err(|e| Error::from(group_error(range_id, e)));
        self.settle(&mut inner);
        info!(range_id, from = me, to, "lease transfer started");
        asked
    }

    /// PD-591: the lease of a range frozen for a merge (`frozen`) moves only to the holder of
    /// the range it merges into (`partner`: that range, its current left neighbour (PD-650,
    /// `frozen_into`), and its holder, read before the worker lock); the merge needs both
    /// leases there (`merge_ranges`), and anywhere else the move would only delay the merge,
    /// during which the range refuses its keys.
    fn frozen_lease_target(
        range_id: u64,
        frozen: Option<u64>,
        partner: Option<(u64, Option<u64>)>,
        to: u64,
    ) -> Result<(), Error> {
        match frozen {
            Some(named) if partner.is_none_or(|(_, holder)| holder != Some(to)) => {
                let left = partner.map_or(named, |(left, _)| left);
                Err(Error::new(
                ErrorCode::Unavailable,
                format!(
                    "range {range_id} is being merged into range {left}: its lease moves only to \
                     the holder of range {left}"
                ),
            )
            .with_retryable(true)
            .with_detail("reason", "merge_in_progress"))
            }
            _ => Ok(()),
        }
    }

    /// `RGN-3001` for a lease operation on a replica that does not serve `range_id`.
    fn not_serving(range_id: u64, hint: Option<u64>) -> Error {
        let mut e = Error::new(
            ErrorCode::NotLeaseholder,
            format!(
                "this node does not hold the lease of range {range_id} (known holder: {})",
                hint.map_or_else(|| "none".to_owned(), |h| h.to_string())
            ),
        );
        if let Some(h) = hint {
            e = e.with_detail("leader", h.to_string());
        }
        e
    }

    /// The holder of the range's lease in force as this replica applied it, if that lease is
    /// still valid by this node's HLC: the node a gateway sends the range's work to
    /// (FR-MM-001). `None` for a range without a lease, with an expired one, on a store without
    /// leases, or for a range this node does not hold. A replica behind on the log may name a
    /// holder that already handed the lease on; that holder answers `RGN-3001` with the next
    /// one (one hop of staleness, never a wrong answer: serving is checked by the holder).
    #[must_use]
    pub fn leaseholder(&self, range_id: u64) -> Option<u64> {
        let hlc = self.hlc.as_ref()?;
        self.leases.as_ref()?;
        let inner = self.lock(range_id);
        let range = inner.ranges.get(&range_id)?;
        let lease = range.lease?;
        let until = self.lease_until(range.options.replica_id, &lease);
        (hlc.now().wall < until).then_some(lease.holder)
    }

    /// This node's view of the leases of every range it holds, in range order (lease
    /// balancing, [`crate::lease_balance`]): the valid holder, the voters and, for the ranges
    /// this node serves, the voters ready to take the lease ([`RaftStore::transfer_lease`]).
    #[must_use]
    pub fn lease_view(&self) -> Vec<RangeLeases> {
        let mut out = Vec::new();
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return out;
        };
        for worker in 0..self.workers.len() {
            let inner = self.lock_worker(worker);
            let now = hlc.now().wall;
            for (&range_id, range) in &inner.ranges {
                let Some(group) = inner.driver.group(range_id) else {
                    continue;
                };
                let voters = group.membership().voters.clone();
                let me = range.options.replica_id;
                let holder = range
                    .lease
                    .filter(|l| now < self.lease_until(me, l))
                    .map(|l| l.holder);
                // Never a range in a merge (PD-590, PD-591): frozen, or kept here by the merge
                // queue (both leases of a merge on one node, the right one not moving under it).
                let can_move = group.is_leader()
                    && range.frozen.is_none()
                    && !self.held_for_merge(range_id)
                    && range.state.applied_term == group.term()
                    && range.holds_lease()
                    && range.lease_pending.is_none()
                    && !group.transferring()
                    && !range.poisoned
                    && range.lease.is_some_and(|l| {
                        now.saturating_add(nanos(options.max_clock_offset))
                            < self.lease_until(me, &l)
                    });
                let ready_targets = if can_move {
                    voters
                        .iter()
                        .copied()
                        .filter(|v| *v != me)
                        .filter(|v| {
                            group
                                .follower_progress(*v)
                                .is_some_and(|(matched, active)| {
                                    active && matched >= range.state.applied_index
                                })
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                out.push(RangeLeases {
                    range_id,
                    holder,
                    voters,
                    ready_targets,
                });
            }
        }
        out.sort_by_key(|r| r.range_id);
        out
    }

    /// One round of lease balancing on this node (FR-MM-002, [`crate::lease_balance`]): plans
    /// over [`RaftStore::lease_view`] and starts at most one [`RaftStore::transfer_lease`].
    /// Returns the `(range id, target)` of the transfer it started. `node_id` is this node's
    /// replica id (the same in every range until placement assigns replica ids, PD-300).
    pub fn balance_leases(&self, node_id: u64) -> Option<(u64, u64)> {
        self.balance_leases_excluding(node_id, &[])
    }

    /// [`RaftStore::balance_leases`] that never targets `excluded` (draining or decommissioning
    /// nodes, PD-701).
    pub fn balance_leases_excluding(&self, node_id: u64, excluded: &[u64]) -> Option<(u64, u64)> {
        self.balance_leases_with(node_id, excluded, &BTreeMap::new())
    }

    /// [`RaftStore::balance_leases_excluding`] with `known`, other nodes' cluster-wide lease
    /// counts ([`lease_balance::plan_with`], PD-749).
    pub fn balance_leases_with(
        &self,
        node_id: u64,
        excluded: &[u64],
        known: &BTreeMap<u64, usize>,
    ) -> Option<(u64, u64)> {
        if self.clock_fenced() {
            return None;
        }
        let (range_id, to) =
            lease_balance::plan_with(node_id, &self.lease_view(), excluded, known)?;
        match self.transfer_lease(range_id, to) {
            Ok(()) => Some((range_id, to)),
            // The view is a snapshot: the state may have moved since (the next round looks
            // again).
            Err(e) => {
                debug!(range_id, to, error = %e, "lease balancing transfer not started");
                None
            }
        }
    }

    /// Drains this node's leases (FR-OPS-005, AC-OPS-005, PD-701): starts the transfer of
    /// every lease it holds and can hand over now to a ready voter outside `excluded`
    /// (`lease_balance::drain_plan`), through [`RaftStore::transfer_lease`], the only safe way
    /// a lease leaves its holder (replication.md §4 "Transfer"). Returns the transfers started
    /// and the number of leases this node still serves afterwards (a transfer in flight
    /// counts until it applied).
    pub fn drain_leases(&self, node_id: u64, excluded: &[u64]) -> (Vec<(u64, u64)>, usize) {
        let mut started = Vec::new();
        if !self.clock_fenced() {
            for (range_id, to) in lease_balance::drain_plan(node_id, &self.lease_view(), excluded) {
                match self.transfer_lease(range_id, to) {
                    Ok(()) => started.push((range_id, to)),
                    Err(e) => debug!(range_id, to, error = %e, "drain transfer not started"),
                }
            }
        }
        let held = self
            .lease_view()
            .iter()
            .filter(|r| r.holder == Some(node_id))
            .count();
        (started, held)
    }

    /// Proposes a membership change on the leader; it is in force once a later
    /// [`RaftStore::membership`] shows it (propose again otherwise, replication.md §2).
    ///
    /// # Errors
    /// As [`RaftStore::start`].
    pub fn propose_membership(
        &self,
        range_id: u64,
        changes: &[Change],
    ) -> Result<(), ReplicaError> {
        let mut inner = self.lock(range_id);
        Self::check(&inner, range_id)?;
        let group = inner
            .driver
            .group_mut(range_id)
            .ok_or_else(|| MvccError::InvalidArgument(format!("no replica of range {range_id}")))?;
        group
            .propose_membership(changes)
            .map_err(|e| group_error(range_id, e))?;
        self.settle(&mut inner);
        Ok(())
    }

    /// Whether this node's replica leads the range's group.
    #[must_use]
    pub fn is_leader(&self, range_id: u64) -> bool {
        let inner = self.lock(range_id);
        inner
            .driver
            .group(range_id)
            .is_some_and(RaftGroup::is_leader)
    }

    /// Whether this node's replica leads the range's group and has applied an entry of its own
    /// term: every entry an earlier leader left in its log is then applied, so a command
    /// evaluated now sees all of them (see [`RaftStore::start`]).
    #[must_use]
    pub fn leads_applied(&self, range_id: u64) -> bool {
        self.fence_term(range_id).is_some()
    }

    /// The term in which this node's replica leads the range with its own term applied
    /// ([`RaftStore::leads_applied`]); `None` otherwise. A proposer evaluates only while it
    /// holds such a term and proposes with [`RaftStore::start_in_term`].
    #[must_use]
    pub fn fence_term(&self, range_id: u64) -> Option<u64> {
        let inner = self.lock(range_id);
        let group = inner.driver.group(range_id)?;
        let applied = inner
            .ranges
            .get(&range_id)
            .is_some_and(|r| r.state.applied_term == group.term());
        (group.is_leader() && applied).then(|| group.term())
    }

    /// For a proposer about to evaluate ([`Replica::fence`]): the term of
    /// [`RaftStore::fence_term`] and the start of the lease this replica may evaluate under
    /// now; `None` when it does not lead with its own term applied or, on a store with leases,
    /// holds no lease that is valid by its clock. Without leases the start is
    /// [`Timestamp::MIN`].
    #[must_use]
    pub fn fence_lease(&self, range_id: u64) -> Option<(u64, Timestamp)> {
        if self.clock_fenced() {
            return None;
        }
        let inner = self.lock(range_id);
        let group = inner.driver.group(range_id)?;
        let range = inner.ranges.get(&range_id)?;
        if !group.is_leader() || range.state.applied_term != group.term() {
            return None;
        }
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return Some((group.term(), Timestamp::MIN));
        };
        let lease = range.lease.filter(|_| range.holds_lease())?;
        let valid = hlc
            .now()
            .wall
            .saturating_add(nanos(options.max_clock_offset))
            < self.lease_until(range.options.replica_id, &lease);
        // Nothing is written at or below the applied closed timestamp either: for the
        // holder's own closed timestamps this changes nothing (its coordinator fenced them).
        // After a merge the larger of the two ranges' closed timestamps carries the right
        // range's promise over to its keys (`merge_floor`, PD-582).
        let floor = range
            .closed_ts
            .map_or(lease.start, |(ct, _)| ct.max(lease.start))
            .max(range.merge_floor);
        valid.then(|| (group.term(), floor))
    }

    /// The replicated GC floor of `range_id` (ADR-048 point 1, `gc_floor` module): one shared
    /// threshold per range, created at the beginning of time, raised as the range applies GC
    /// commands, merges and snapshots and when it opens. It only rises.
    #[must_use]
    pub fn gc_floor(&self, range_id: u64) -> Arc<GcThreshold> {
        Arc::clone(
            locked(&self.floors)
                .entry(range_id)
                .or_insert_with(|| Arc::new(GcThreshold::default())),
        )
    }

    /// Whether this replica serves the range now, reads and proposals: it leads with its own
    /// term applied and, on a store with leases, holds a lease that is valid by its clock
    /// ([`RaftStore::fence_lease`]). What a caller that looks for the node to send work to
    /// should ask, rather than [`RaftStore::leads_applied`].
    #[must_use]
    pub fn serves(&self, range_id: u64) -> bool {
        self.fence_lease(range_id).is_some()
    }

    /// Whether this replica may serve a read at `read_ts` now (replication.md §4 "Serving"):
    /// `Ok` is the start of the lease it serves under, the low-water mark of the range's
    /// timestamp cache. A store without leases serves everything ([`Timestamp::MIN`]).
    ///
    /// # Errors
    /// [`ReplicaError::NotLeader`] (`RGN-3001`) with the known leader, unless that is this
    /// replica, when it does not hold a lease that covers `read_ts` by its clock.
    pub fn read_fence(&self, range_id: u64, read_ts: Timestamp) -> Result<Timestamp, ReplicaError> {
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return Ok(Timestamp::MIN);
        };
        // A node whose clock the offset monitor condemned serves nothing (PD-410).
        if !self.clock_fenced() {
            // Held across the clock reading: a transfer clears the copy and picks its start
            // under this lock, so a read that passes here is below that start.
            let mut serving = locked(&self.serving);
            if let Some(s) = serving.get_mut(&range_id).filter(|s| s.until != 0) {
                let at = hlc.now().max(read_ts);
                if at.wall.saturating_add(nanos(options.max_clock_offset)) < s.until {
                    s.served = s.served.max(read_ts);
                    return Ok(s.start);
                }
            }
        }
        let inner = self.lock(range_id);
        let me = inner.ranges.get(&range_id).map(|r| r.options.replica_id);
        let leader = inner
            .driver
            .group(range_id)
            .and_then(RaftGroup::leader)
            .filter(|l| Some(*l) != me);
        Err(ReplicaError::NotLeader { range_id, leader })
    }

    /// Waits, at most one lease duration on `clock`, while this replica leads the range with
    /// its own term applied and holds the applied lease, not given away, but is too close to
    /// its expiration to use it (PD-530; replication.md §4 "Extension"). Only the extension is
    /// missing then, which the tick proposes and nobody else can take over before it applies
    /// or this replica steps down; a slow log sync must not turn that gap into `RGN-3001`
    /// without a leader. Returns whether the replica serves again; `false` at once in any
    /// other state, on a store without leases or with a fenced clock.
    pub fn await_extension(&self, range_id: u64, clock: &dyn Clock) -> bool {
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return false;
        };
        let until = clock.monotonic().saturating_add(options.duration);
        let worker = &self.workers[self.worker_of(range_id)];
        let mut inner = self.lock(range_id);
        loop {
            // Published under the store lock after every round of passes (`publish_serving`):
            // non-zero exactly in the state described above.
            let expiration = locked(&self.serving).get(&range_id).map_or(0, |s| s.until);
            if expiration == 0 || self.clock_fenced() {
                return false;
            }
            if hlc
                .now()
                .wall
                .saturating_add(nanos(options.max_clock_offset))
                < expiration
            {
                return true;
            }
            let now = clock.monotonic();
            if now >= until {
                return false;
            }
            let slice = until.saturating_sub(now).min(WAIT_SLICE);
            inner = worker
                .progressed
                .wait_timeout(inner, slice)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Waits, at most until its lease expires by `clock`'s HLC reading, while this replica
    /// holds the applied lease of the range, not given away, but does not lead with its own
    /// term applied, and no other leader is known: the right range of a split right after it
    /// opened (it copied the lease and campaigns at once), or a leaseholder re-elected after a
    /// term change (PD-612; replication.md §4 "Extension"). Nobody else may serve the range
    /// before that expiration, so the wait delays nothing another node could do; a refusal
    /// now would only make the caller retry (`RGN-3001`). Returns whether the replica serves
    /// ([`RaftStore::fence_lease`]); `false` as soon as another leader is known, the lease is
    /// gone or about to expire, on a store without leases or with a fenced clock.
    pub fn await_leadership(&self, range_id: u64, clock: &dyn Clock) -> bool {
        let (Some(options), Some(hlc)) = (&self.leases, &self.hlc) else {
            return false;
        };
        let until = clock.monotonic().saturating_add(options.duration);
        let worker = &self.workers[self.worker_of(range_id)];
        let mut inner = self.lock(range_id);
        loop {
            if self.clock_fenced() {
                return false;
            }
            let (Some(group), Some(range)) =
                (inner.driver.group(range_id), inner.ranges.get(&range_id))
            else {
                return false;
            };
            if group.is_leader() && range.state.applied_term == group.term() {
                drop(inner);
                return self.fence_lease(range_id).is_some();
            }
            let me = range.options.replica_id;
            let usable = range.holds_lease()
                && range.lease.is_some_and(|l| {
                    hlc.now()
                        .wall
                        .saturating_add(nanos(options.max_clock_offset))
                        < self.lease_until(me, &l)
                });
            if !usable || range.poisoned || group.leader().is_some_and(|l| l != me) {
                return false;
            }
            let now = clock.monotonic();
            if now >= until {
                return false;
            }
            let slice = until.saturating_sub(now).min(WAIT_SLICE);
            inner = worker
                .progressed
                .wait_timeout(inner, slice)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The lease in force for the range as this replica applied it.
    #[must_use]
    pub fn lease(&self, range_id: u64) -> Option<Lease> {
        self.lock(range_id)
            .ranges
            .get(&range_id)
            .and_then(|r| r.lease)
    }

    /// The configuration of the range's group as this replica applied it.
    #[must_use]
    pub fn membership(&self, range_id: u64) -> Option<Membership> {
        let inner = self.lock(range_id);
        inner.driver.group(range_id).map(|g| g.membership().clone())
    }

    /// The leader of the range's group in the current term as this replica knows it (cluster
    /// membership API, PD-380).
    #[must_use]
    pub fn leader(&self, range_id: u64) -> Option<u64> {
        self.lock(range_id)
            .driver
            .group(range_id)
            .and_then(RaftGroup::leader)
    }

    /// The replication lag of every follower of every range this node leads, as
    /// `(range id, lag)` (replication.md §7; [`crate::replication_lag`]). Empty on a node that
    /// leads nothing: only a leader knows the followers' positions.
    #[must_use]
    pub fn replication_lag(&self) -> Vec<(u64, FollowerLag)> {
        let mut out = Vec::new();
        for worker in 0..self.workers.len() {
            let inner = self.lock_worker(worker);
            for (&range_id, range) in &inner.ranges {
                let Some(group) = inner.driver.group(range_id) else {
                    continue;
                };
                let lags =
                    range
                        .lag
                        .lags(&range.state, group.last_index(), &group.follower_matches());
                out.extend(lags.into_iter().map(|lag| (range_id, lag)));
            }
        }
        // In range order whatever the shards, as with one worker.
        out.sort_by_key(|(range_id, _)| *range_id);
        out
    }

    /// Tells the leader of the range on this node what became of a snapshot it sent to replica
    /// `to` (the transport calls this for every message with [`PeerMessage::is_snapshot`]
    /// once it is delivered or lost; raft-rs sends nothing more to that replica until then).
    pub fn report_snapshot(&self, range_id: u64, to: u64, status: SnapshotStatus) {
        // A staged payload the transport never took (a transport that does not stage) dies
        // with its report: its file is deleted.
        drop(locked(&self.snapshots.outgoing).remove(&(range_id, to)));
        let mut inner = self.lock(range_id);
        if let Some(group) = inner.driver.group_mut(range_id)
            && let Err(e) = group.report_snapshot(to, status)
        {
            error!(range_id, to, error = %e, "snapshot report refused");
        }
        self.settle(&mut inner);
    }

    /// Whether the range's replica still applies entries: neither it nor the store was
    /// poisoned by a failure (readiness probe; reopening clears both).
    #[must_use]
    pub fn is_healthy(&self, range_id: u64) -> bool {
        Self::check(&self.lock(range_id), range_id).is_ok()
    }

    /// Whether every range this node holds is in service (readiness probe, AC-OPS-003): no
    /// worker failed and no range waits to be rebuilt. A new replica waiting for its first
    /// snapshot does not count: rebalancing would take nodes out of service.
    #[must_use]
    pub fn all_healthy(&self) -> bool {
        self.failure().is_none() && self.quarantined_ranges() == 0
    }

    /// Why the store can no longer be trusted, once a critical write failed: the Raft log, the
    /// engine's MANIFEST or a Raft pass. Nothing repairs it but a restart, so its owner stops
    /// the process (ADR-053). Takes no lock: a write in progress does not delay the answer.
    #[must_use]
    pub fn failure(&self) -> Option<&str> {
        // The write that failed first explains the pass that failed on it.
        let own = [&*self.log_failure, &self.failure];
        let own = || own.into_iter().find_map(OnceLock::get);
        self.engine.failure().or_else(|| own().map(String::as_str))
    }

    /// Snapshots this store installed since it was created.
    #[must_use]
    pub fn snapshots_installed(&self) -> u64 {
        self.sum_workers(|inner| inner.snapshots_installed)
    }

    /// Generates the snapshots this store's leaders send off the Raft pass, on `spawner`
    /// (PD-753): raft-rs is told "temporarily unavailable" until the generation is done and
    /// gets it at its next request. `rustegond` sets its blocking pool; without a spawner
    /// (tests, the simulator) a snapshot is generated inside the pass, deterministically.
    pub fn set_snapshot_spawner(&self, spawner: SnapshotSpawner) {
        *locked(&self.snapshots.spawner) = Some(spawner);
    }

    /// Generates the snapshots this store sends as leader into encrypted staging files past
    /// `staging.threshold` bytes, instead of memory (PD-296, leader side; the peer transport
    /// sets this at start with its own staging directory and threshold). The message raft-rs
    /// sends then carries a token in place of the payload, which the transport exchanges for
    /// the file ([`RaftStore::take_staged_snapshot`]).
    pub fn set_snapshot_staging(&self, staging: SnapshotStaging) {
        *locked(&self.snapshots.staging) = Some(staging);
    }

    /// The payload of a snapshot message this store generated into a staging file, handed over
    /// once (the file is deleted with the last handle): `Ok(None)` for a message that carries
    /// its payload, or is not a snapshot. A transport sends the file's bytes in place of the
    /// message's data.
    ///
    /// # Errors
    /// [`ReplicaError::Log`] (`RGN-3002`) when the message names a staged payload that is gone
    /// (taken already, or replaced by a newer snapshot for that follower): the transport
    /// reports the snapshot as failed and raft-rs sends another one.
    pub fn take_staged_snapshot(
        &self,
        range_id: u64,
        message: &PeerMessage,
    ) -> Result<Option<Arc<dyn File>>, ReplicaError> {
        let Some(serial) = message
            .snapshot_parts()
            .and_then(|(_, data)| parse_staged_token(data))
        else {
            return Ok(None);
        };
        let mut outgoing = locked(&self.snapshots.outgoing);
        match outgoing.remove(&(range_id, message.to())) {
            Some((s, payload)) if s == serial => Ok(Some(payload)),
            other => {
                // A newer snapshot for this follower stays.
                if let Some(newer) = other {
                    outgoing.insert((range_id, message.to()), newer);
                }
                Err(ReplicaError::Log(Error::new(
                    ErrorCode::Unavailable,
                    format!("range {range_id}: staged snapshot {serial} is gone"),
                )))
            }
        }
    }

    /// Commands and leases this store proposed as the leader of their range, i.e. appended to
    /// its log, whatever became of them (FR-OPS-001). Membership changes are not counted.
    #[must_use]
    pub fn proposals(&self) -> u64 {
        self.proposals.load(Ordering::Relaxed)
    }

    /// Ranges whose Raft group this store leads now (FR-OPS-001).
    #[must_use]
    pub fn leader_ranges(&self) -> u64 {
        self.sum_workers(|inner| {
            let led = inner
                .ranges
                .keys()
                .filter(|id| inner.driver.group(**id).is_some_and(RaftGroup::is_leader));
            led.count() as u64
        })
    }

    /// Fallbacks of an epoch lease to a v1 one proposed by this store (ADR-045 point 7, the
    /// flap rate of PD-684). Counted at the proposal: one that a leader change drops is
    /// proposed again and counted again.
    #[must_use]
    pub fn epoch_lease_fallbacks(&self) -> u64 {
        self.epoch_fallbacks.load(Ordering::Relaxed)
    }

    /// Ranges this store reopened after a snapshot failed to install (PD-310 (c)).
    #[must_use]
    pub fn snapshot_installs_failed(&self) -> u64 {
        self.installs_failed.load(Ordering::Relaxed)
    }

    /// Snapshots this store generated into a staging file since it was created.
    #[must_use]
    pub fn snapshots_staged(&self) -> u64 {
        self.snapshots.staged.load(Ordering::Relaxed)
    }

    /// Purge requests refused because they would have removed an entry that is unapplied or
    /// not flushed to SSTs (TC-REP-007): 0 unless the purge rule is broken.
    #[must_use]
    pub fn purge_violations(&self) -> u64 {
        self.sum_workers(|inner| inner.purge_violations)
    }

    /// The first and last index of the range's log on this node.
    #[must_use]
    pub fn log_bounds(&self, range_id: u64) -> (u64, u64) {
        let inner = self.lock(range_id);
        let log = inner
            .driver
            .log()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (log.first_index(range_id), log.last_index(range_id))
    }

    /// The highest index of the range whose effects are applied and flushed to SSTs here.
    #[must_use]
    pub fn durable_index(&self, range_id: u64) -> u64 {
        self.lock(range_id)
            .ranges
            .get(&range_id)
            .map_or(0, |r| r.durable)
    }

    /// The applied state of the range's replica (the initial state for an unknown range).
    #[must_use]
    pub fn applied_state(&self, range_id: u64) -> RangeAppliedState {
        let inner = self.lock(range_id);
        inner
            .ranges
            .get(&range_id)
            .map_or_else(|| RangeAppliedState::initial(range_id), |r| r.state)
    }
}

/// Longest sleep of [`RaftStore::wait_until`] before it looks at its clock again.
const WAIT_SLICE: Duration = Duration::from_millis(10);

/// The error of a proposal whose outcome cannot be known (`RGN-3002`, not retryable: the
/// command may or may not be applied).
fn outcome_unknown(message: String) -> ReplicaError {
    ReplicaError::Log(Error::new(ErrorCode::Unavailable, message).with_retryable(false))
}

/// The ticker of a node (replication.md §2 "Raft replica"): ticks `store` every `interval` of
/// `clock` (`raft.tick_interval_ms`) until the task running it is aborted. Election and
/// heartbeat timeouts are counted in these ticks, and a leader without a quorum steps down only
/// when ticked. The tick runs on the blocking pool (it takes a worker lock and may write the
/// log); a slow tick delays the next one rather than bunching them up.
///
/// Each raft worker has a loop of its own (replication.md §2 "Raft workers", PD-420): a
/// worker held up by a slow pass delays the ticks of its own ranges only, so the others keep
/// their heartbeats, elections and leases. The loops end with the task running this one (a
/// dropped `JoinSet` aborts them).
pub async fn run_ticker(store: Arc<RaftStore>, clock: Arc<dyn Clock>, interval: Duration) {
    let mut loops = tokio::task::JoinSet::new();
    for worker in 0..store.workers() {
        let (store, clock) = (Arc::clone(&store), Arc::clone(&clock));
        loops.spawn(async move {
            loop {
                clock.sleep(interval).await;
                let store = Arc::clone(&store);
                if let Err(e) = tokio::task::spawn_blocking(move || store.tick_worker(worker)).await
                {
                    error!(worker, error = %e, "raft tick failed to run");
                }
            }
        });
    }
    while loops.join_next().await.is_some() {}
}

/// One range's replica on a [`RaftStore`], as the transaction layer sees it.
///
/// `propose` is durable on a majority and applied here on `Ok`; `propose_deferred` and
/// `propose_unsynced` keep the trait's defaults (ADR-038, ADR-040: a Raft replica implements
/// its own later).
#[derive(Clone)]
pub struct RaftReplica {
    store: Arc<RaftStore>,
    range_id: u64,
    gc: Option<Arc<GcThreshold>>,
    /// The range's replicated GC floor ([`RaftStore::gc_floor`], ADR-048).
    floor: Arc<GcThreshold>,
    /// See [`RaftReplica::with_idle`].
    idle: Option<Arc<dyn Fn() + Send + Sync>>,
    /// What the last [`Replica::fence`] saw (shared by clones: one proposer per range).
    fence: Arc<Mutex<Fence>>,
    /// The clock deadlines are measured on ([`RaftReplica::with_clock`]).
    clock: Option<Arc<dyn Clock>>,
    /// See [`RaftReplica::with_wait_limit`].
    wait_limit: Option<Duration>,
}

/// The leadership a proposer's evaluation started in ([`Replica::fence`]).
#[derive(Debug, Clone, Copy)]
enum Fence {
    /// No fence yet: proposals are not checked (callers that evaluate nothing, tests).
    Unset,
    /// The replica led in this term with its own term applied.
    Term(u64),
    /// It did not: the next proposal is refused.
    NotReady,
}

impl std::fmt::Debug for RaftReplica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftReplica")
            .field("range_id", &self.range_id)
            .finish_non_exhaustive()
    }
}

impl RaftReplica {
    /// The replica of `range_id` on `store` (opened with [`RaftStore::open_range`]).
    #[must_use]
    pub fn new(store: Arc<RaftStore>, range_id: u64, gc: Option<Arc<GcThreshold>>) -> Self {
        let floor = store.gc_floor(range_id);
        Self {
            store,
            range_id,
            gc,
            floor,
            idle: None,
            fence: Arc::new(Mutex::new(Fence::Unset)),
            clock: None,
            wait_limit: None,
        }
    }

    /// Measures the deadline of every `propose` (`Replica::propose`, PD-301) on `clock`, the
    /// clock the node's requests take their deadlines from ([`RaftStore::wait_until`]): past it
    /// the proposal's outcome is unknown (`RGN-3002`). Without a clock deadlines are ignored.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// As [`RaftReplica::with_clock`], and bounds the wait of every `propose` to `limit` as
    /// well, also of a proposal without a deadline of its own (a background job's), so a
    /// cut-off leader cannot hold any caller forever; the earlier of the two wins.
    #[must_use]
    pub fn with_wait_limit(mut self, clock: Arc<dyn Clock>, limit: Duration) -> Self {
        self.clock = Some(clock);
        self.wait_limit = Some(limit);
        self
    }

    /// Makes a waiting `propose` call `idle` instead of sleeping ([`RaftStore::wait_with`]):
    /// for simulations that run every node on one thread.
    #[must_use]
    pub fn with_idle(mut self, idle: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.idle = Some(idle);
        self
    }
}

impl Replica for RaftReplica {
    fn range_id(&self) -> u64 {
        self.range_id
    }

    fn engine(&self) -> &LsmEngine {
        &self.store.engine
    }

    fn gc_threshold(&self) -> Option<&GcThreshold> {
        self.gc.as_deref()
    }

    fn gc_floor(&self) -> Option<&GcThreshold> {
        Some(&self.floor)
    }

    fn applied_closed(&self) -> Option<Timestamp> {
        self.store.closed_timestamp(self.range_id).map(|(ts, _)| ts)
    }

    fn fence(&self) -> Timestamp {
        let lease = self.store.fence_lease(self.range_id).or_else(|| {
            (self.await_extension() || self.await_leadership())
                .then(|| self.store.fence_lease(self.range_id))?
        });
        let (fence, low_water) = match lease {
            Some((term, start)) => (Fence::Term(term), start),
            None => (Fence::NotReady, Timestamp::MIN),
        };
        *self.fence.lock().unwrap_or_else(PoisonError::into_inner) = fence;
        low_water
    }

    fn check_keys(&self, start: &[u8], end: Option<&[u8]>) -> Result<(), ReplicaError> {
        self.store.check_keys(self.range_id, start, end)
    }

    fn read_fence(&self, read_ts: Timestamp) -> Result<Timestamp, ReplicaError> {
        match self.store.read_fence(self.range_id, read_ts) {
            Err(ReplicaError::NotLeader { .. }) if self.await_extension() => {
                self.store.read_fence(self.range_id, read_ts)
            }
            served => served,
        }
    }

    fn propose(
        &self,
        cmd: ReplicaCommand,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        // The before/after-append boundary of a proposal (PD-610). Every `NotLeader` of this
        // first half is returned before `RaftGroup::propose` appended anything: the fence's
        // `NotReady`, `propose_in_term`'s leadership, term and lease checks, and the group's
        // own `proposable`/`live` checks (`GroupError::NotLeader`/`Removed`). The command never
        // reached a log, so it is `Unproposed` (retryable). The fault point after the append
        // answers outcome unknown, not `NotLeader`.
        let ticket = self
            .fenced_term()
            .and_then(|term| self.store.start_in_term(self.range_id, &cmd, term))
            .map_err(unproposed)?;
        // From here the entry is in the leader's log: a `NotLeader` of the wait (another
        // term's entry at the index, or the index cut off the log) stays `NotLeader`, whose
        // outcome the transaction layer treats as unknown (PD-611).
        self.wait(&ticket, deadline)
    }

    fn queue_closed(
        &self,
        closed: Timestamp,
        generation: u64,
    ) -> Result<Option<QueuedClosed>, ReplicaError> {
        let ticket = self.store.start_closed_at(
            self.range_id,
            closed,
            self.fenced_term()?,
            Some(generation),
        )?;
        Ok(ticket.map(|Ticket { index, term, .. }| QueuedClosed { index, term }))
    }

    fn await_closed(
        &self,
        queued: QueuedClosed,
        deadline: Option<Duration>,
    ) -> Result<(), ReplicaError> {
        let ticket = Ticket {
            range_id: self.range_id,
            index: queued.index,
            term: queued.term,
        };
        self.store.settle_through(&ticket);
        self.wait(&ticket, deadline).map(|_| ())
    }

    /// [`RaftStore::await_voters_applied`] on the replica's clock; not known (`false`) without
    /// one or with an idle callback, under the conditions of `RaftReplica::await_extension`.
    fn await_voters(&self, limit: Duration) -> bool {
        match (&self.clock, &self.idle) {
            (Some(clock), None) => self
                .store
                .await_voters_applied(self.range_id, &**clock, limit),
            _ => false,
        }
    }

    fn await_decided(&self, deadline: Option<Duration>) -> bool {
        // Without a clock no proposal ends at a deadline (`wait`).
        self.clock
            .as_ref()
            .is_none_or(|c| self.store.await_decided(self.range_id, &**c, deadline))
    }

    fn applied_state(&self) -> RangeAppliedState {
        self.store.applied_state(self.range_id)
    }

    fn meta_scan(&self, key: &[u8], limit: usize) -> Result<Vec<Vec<u8>>, ReplicaError> {
        if self.range_id != range_desc::FIRST_RANGE_ID {
            return Err(rustegon_mvcc::replica::no_meta(self.range_id));
        }
        let found = range_desc::MetaReader::scan_meta(&*self.store.engine, key, limit)?;
        Ok(found.iter().map(RangeDescriptor::encode).collect())
    }

    fn meta_put(&self, update: &[u8], deadline: Option<Duration>) -> Result<(), ReplicaError> {
        if self.range_id != range_desc::FIRST_RANGE_ID {
            return Err(rustegon_mvcc::replica::no_meta(self.range_id));
        }
        // A record another node sent: refused here, before anything is logged, if it does
        // not decode (the apply would make it an empty command anyway).
        let descriptors =
            meta1::decode_update(update).map_err(|e| MvccError::InvalidArgument(e.to_string()))?;
        // Before the append, a refusal (no lease, leadership moved) is `Unproposed`: the
        // router sends the update to range 1's leaseholder (PD-610).
        let ticket = self
            .store
            .start_meta1_update(&descriptors)
            .map_err(unproposed)?;
        self.wait(&ticket, deadline).map(|_| ())
    }

    fn proposer_view(&self) -> Option<ProposerView> {
        let term = self.store.fence_term(self.range_id)?;
        let d = self.store.descriptor(self.range_id)?;
        Some(ProposerView {
            term,
            generation: d.generation,
            start: d.start,
            end: d.end,
        })
    }
}

impl RaftReplica {
    /// [`RaftStore::await_extension`] on the replica's clock (PD-530). Not without a clock, nor
    /// with an idle callback: a single-threaded simulation would wait for a tick only it runs.
    fn await_extension(&self) -> bool {
        match (&self.clock, &self.idle) {
            (Some(clock), None) => self.store.await_extension(self.range_id, &**clock),
            _ => false,
        }
    }

    /// [`RaftStore::await_leadership`] on the replica's clock (PD-612), under the conditions
    /// of [`RaftReplica::await_extension`].
    fn await_leadership(&self) -> bool {
        match (&self.clock, &self.idle) {
            (Some(clock), None) => self.store.await_leadership(self.range_id, &**clock),
            _ => false,
        }
    }

    /// The term of the last [`Replica::fence`], which a proposal must still lead in.
    fn fenced_term(&self) -> Result<Option<u64>, ReplicaError> {
        match *self.fence.lock().unwrap_or_else(PoisonError::into_inner) {
            Fence::Unset => Ok(None),
            Fence::Term(term) => Ok(Some(term)),
            Fence::NotReady => Err(ReplicaError::NotLeader {
                range_id: self.range_id,
                leader: None,
            }),
        }
    }

    /// Waits for the outcome of `ticket` as configured (module docs of [`RaftReplica`]).
    fn wait(
        &self,
        ticket: &Ticket,
        deadline: Option<Duration>,
    ) -> Result<RangeAppliedState, ReplicaError> {
        if let Some(idle) = &self.idle {
            return self.store.wait_with(ticket, &**idle);
        }
        let Some(clock) = &self.clock else {
            return self.store.wait(ticket);
        };
        // PD-301: the request's own deadline, capped by the replica's wait limit.
        let limit = self.wait_limit.map(|l| clock.monotonic().saturating_add(l));
        match deadline.into_iter().chain(limit).min() {
            Some(at) => self.store.wait_until(ticket, &**clock, at),
            None => self.store.wait(ticket),
        }
    }
}

/// The parts of `span` that no range of `owners` owns, in key order. The range-id-local area is
/// never among them: it also holds the marks of removed replicas (`replica_tombstone`), which
/// belong to no range of the store and must not be lost silently (PD-741).
fn unowned(span: &Span, owners: &[RangeDescriptor]) -> Result<Vec<Span>, ReplicaError> {
    let mut owned: Vec<Span> = vec![(
        vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER],
        vec![LOCAL_PREFIX, LOCAL_RANGE_ID_MARKER + 1],
    )];
    for d in owners {
        owned.extend(d.spans()?);
    }
    owned.sort();
    let (mut at, end) = (span.0.clone(), &span.1);
    let mut out = Vec::new();
    for (start, stop) in owned {
        if at >= *end {
            break;
        }
        if start > at {
            out.push((at.clone(), start.min(end.clone())));
        }
        at = at.max(stop);
    }
    if at < *end {
        out.push((at, end.clone()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use std::path::Path;

    use rustegon_mvcc::Timestamp;
    use rustegon_raft::{LogStore, LogStoreOptions};
    use rustegon_sim::SimFileSystem;
    use rustegon_sim_api::OpenMode;
    use rustegon_storage::{EngineOptions, WriteBatch};

    use super::*;

    const RANGE: u64 = 7;

    /// Queued messages, and a node cut off from the others.
    #[derive(Default)]
    struct Net(Mutex<VecDeque<PeerMessage>>, Mutex<Option<u64>>);

    impl Transport for Net {
        fn send(&self, _range_id: u64, message: PeerMessage) {
            self.0.lock().unwrap().push_back(message);
        }
    }

    fn open(net: &Arc<Net>, id: u64) -> Arc<RaftStore> {
        open_on(net, id, &Arc::new(SimFileSystem::new()))
    }

    fn open_on(net: &Arc<Net>, id: u64, fs: &Arc<SimFileSystem>) -> Arc<RaftStore> {
        try_open_on(net, id, fs).unwrap()
    }

    fn try_open_on(
        net: &Arc<Net>,
        id: u64,
        fs: &Arc<SimFileSystem>,
    ) -> Result<Arc<RaftStore>, ReplicaError> {
        let engine = LsmEngine::open(fs.clone(), Path::new("/lsm"), EngineOptions::default());
        let log = LogStore::open(
            fs.clone(),
            Path::new("/log"),
            LogStoreOptions {
                segment_size: 1 << 20,
                encryption: None,
                archive_floor: None,
            },
        );
        let store = Arc::new(RaftStore::new(
            Arc::new(engine.unwrap()),
            Arc::new(Mutex::new(log.unwrap())),
            net.clone(),
        ));
        store
            .open_range(&RangeOptions {
                range_id: RANGE,
                replica_id: id,
                bootstrap: Membership::voters([1, 2, 3]),
                election_ticks: 10 + 3 * usize::try_from(id).unwrap(),
                heartbeat_ticks: 2,
                election_jitter_ticks: 1,
                // Small: a node left behind by a few entries needs a snapshot.
                log_retention_entries: 5,
            })
            .map(|()| store)
    }

    /// Ticks every node, then delivers every queued message (snapshots reported delivered,
    /// as the transport does; those from or to the cut-off node are lost), until `done`.
    #[track_caller]
    fn run_until(stores: &BTreeMap<u64, Arc<RaftStore>>, net: &Net, done: impl FnMut() -> bool) {
        run_until_with(stores, net, |_, _| {}, done);
    }

    /// As [`run_until`]; `around` sees every snapshot delivery before (`true`) and after
    /// (`false`) its step. A payload the leader staged is taken from it and stepped from its
    /// file, as the peer transport does (PD-296).
    #[track_caller]
    fn run_until_with(
        stores: &BTreeMap<u64, Arc<RaftStore>>,
        net: &Net,
        mut around: impl FnMut(&PeerMessage, bool),
        mut done: impl FnMut() -> bool,
    ) {
        for _ in 0..2000 {
            if done() {
                return;
            }
            for store in stores.values() {
                store.tick();
            }
            loop {
                let Some(message) = net.0.lock().unwrap().pop_front() else {
                    break;
                };
                let (from, to, snapshot) = (message.from(), message.to(), message.is_snapshot());
                if net.1.lock().unwrap().is_some_and(|c| c == from || c == to) {
                    continue;
                }
                if !snapshot {
                    stores[&to].step(RANGE, message);
                    continue;
                }
                around(&message, true);
                match stores[&from].take_staged_snapshot(RANGE, &message).unwrap() {
                    Some(payload) => {
                        let (head, _) = message.snapshot_parts().unwrap();
                        let head = rustegon_raft::wire::SnapshotHead {
                            data_len: 0,
                            ..head
                        };
                        let bare = PeerMessage::from_snapshot(&head, Vec::new()).unwrap();
                        stores[&to].step_staged(RANGE, bare, payload);
                    }
                    None => stores[&to].step(RANGE, message.clone()),
                }
                around(&message, false);
                stores[&from].report_snapshot(RANGE, to, SnapshotStatus::Delivered);
            }
        }
        panic!("never happened");
    }

    fn put(store: &RaftStore, k: u8) -> Ticket {
        let mut batch = WriteBatch::new();
        batch.put(&[0x03, b'k', k], vec![k]);
        let cmd = ReplicaCommand::new(Timestamp::new(u64::from(k) + 1, 0), batch);
        store.start(RANGE, &cmd).unwrap()
    }

    fn user_data(store: &RaftStore) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut it = store.engine().iterator(None).unwrap();
        it.seek(&[0x03]).unwrap();
        let mut out = Vec::new();
        while it.valid() {
            out.push((it.key().to_vec(), it.value().to_vec()));
            it.next().unwrap();
        }
        out
    }

    /// A follower whose range was poisoned by an apply failure asks the leader for a snapshot
    /// (raft-rs `request_snapshot`), installs it although its log matches, and is healthy
    /// again with every entry it skipped meanwhile.
    #[test]
    fn fr_rep_001_poisoned_follower_recovers_through_a_requested_snapshot() {
        let net = Arc::new(Net::default());
        let stores: BTreeMap<u64, Arc<RaftStore>> =
            (1..=3).map(|id| (id, open(&net, id))).collect();
        let leader = || {
            stores
                .iter()
                .find(|(_, s)| s.leads_applied(RANGE))
                .map(|(id, _)| *id)
        };
        run_until(&stores, &net, || leader().is_some());
        let l = leader().unwrap();
        let f = *stores.keys().find(|id| **id != l).unwrap();
        let mut end = 0;
        for k in 0..5 {
            end = put(&stores[&l], k).index();
        }
        let applied = |id: u64| stores[&id].applied_state(RANGE).applied_index;
        run_until(&stores, &net, || {
            stores.keys().all(|&id| applied(id) >= end)
        });

        // What an entry failing to apply leaves behind (the `apply` error branch).
        stores[&f]
            .lock(RANGE)
            .ranges
            .get_mut(&RANGE)
            .unwrap()
            .poisoned = true;
        assert!(!stores[&f].is_healthy(RANGE));
        for k in 5..10 {
            put(&stores[&l], k);
        }
        run_until(&stores, &net, || {
            stores[&f].is_healthy(RANGE) && applied(f) == applied(l)
        });
        assert_eq!(stores[&f].snapshots_installed(), 1);
        assert_eq!(user_data(&stores[&f]).len(), 10);
        assert_eq!(user_data(&stores[&f]), user_data(&stores[&l]));
        assert_eq!(
            stores[&f].applied_state(RANGE),
            stores[&l].applied_state(RANGE)
        );
    }

    /// Three stores with 40 documents of 4 KiB each, flushed to one SST per store.
    fn flushed_stores(
        net: &Arc<Net>,
    ) -> (
        BTreeMap<u64, Arc<SimFileSystem>>,
        BTreeMap<u64, Arc<RaftStore>>,
    ) {
        let disks: BTreeMap<u64, Arc<SimFileSystem>> = (1..=3)
            .map(|id| (id, Arc::new(SimFileSystem::new())))
            .collect();
        let stores: BTreeMap<u64, Arc<RaftStore>> = disks
            .iter()
            .map(|(&id, fs)| (id, open_on(net, id, fs)))
            .collect();
        run_until(&stores, net, || leader_of(&stores).is_some());
        let l = leader_of(&stores).unwrap();
        let mut end = 0;
        for k in 0..40u8 {
            let mut batch = WriteBatch::new();
            // Incompressible enough that the documents fill many blocks.
            #[allow(clippy::cast_possible_truncation)] // any byte will do
            let value: Vec<u8> = (0..4096u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ k)
                .collect();
            batch.put(&[0x03, b'k', k], value);
            let cmd = ReplicaCommand::new(Timestamp::new(u64::from(k) + 1, 0), batch);
            end = stores[&l].start(RANGE, &cmd).unwrap().index();
        }
        run_until(&stores, net, || {
            stores
                .values()
                .all(|s| s.applied_state(RANGE).applied_index >= end)
        });
        for store in stores.values() {
            store.engine().flush().unwrap();
        }
        (disks, stores)
    }

    fn leader_of(stores: &BTreeMap<u64, Arc<RaftStore>>) -> Option<u64> {
        stores
            .iter()
            .find(|(_, s)| s.leads_applied(RANGE))
            .map(|(id, _)| *id)
    }

    /// Flips a bit in the middle of the largest SST of `fs` (a data block); returns its path.
    fn damage(fs: &SimFileSystem) -> (PathBuf, Vec<u8>) {
        let (path, mut bytes) = fs
            .read_dir(Path::new("/lsm"))
            .unwrap()
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "sst"))
            .map(|p| {
                let file = fs.open(&p, OpenMode::Read).unwrap();
                let mut bytes = vec![0; usize::try_from(file.size().unwrap()).unwrap()];
                file.read_exact_at(&mut bytes, 0).unwrap();
                (p, bytes)
            })
            .max_by_key(|(_, b)| b.len())
            .unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x04;
        let mut file = fs.open(&path, OpenMode::Truncate).unwrap();
        file.append(&bytes).unwrap();
        file.sync_data().unwrap();
        (path, bytes)
    }

    fn scan(store: &RaftStore) -> Result<usize, rustegon_storage::StorageError> {
        let mut it = store.engine().iterator(None)?;
        it.seek(&[0x03])?;
        let mut n = 0;
        while it.valid() {
            n += 1;
            it.next()?;
        }
        Ok(n)
    }

    /// NFR-REL-003, ADR-052: a replica that meets a corrupt block, follower or leader, takes
    /// no part in serving until it rebuilt itself from a healthy leader's snapshot; then it
    /// reads complete data, and its compactions get rid of the damaged file.
    #[test]
    fn nfr_rel_003_corrupt_replica_rebuilds_itself_from_a_snapshot() {
        for damage_the_leader in [false, true] {
            let net = Arc::new(Net::default());
            let (disks, stores) = flushed_stores(&net);
            let l = leader_of(&stores).unwrap();
            let victim = if damage_the_leader {
                l
            } else {
                *stores.keys().find(|id| **id != l).unwrap()
            };
            let (path, _) = damage(&disks[&victim]);
            assert!(stores[&victim].is_healthy(RANGE), "not known before a read");
            assert!(scan(&stores[&victim]).unwrap_err().is_corruption());
            stores[&victim].tick();
            assert!(!stores[&victim].is_healthy(RANGE), "quarantined");
            assert_eq!(stores[&victim].quarantined_ranges(), 1);
            // Whichever range it is (AC-OPS-003): this one is not range 1.
            assert!(stores[&victim].is_healthy(1) && !stores[&victim].all_healthy());

            run_until(&stores, &net, || {
                stores[&victim].is_healthy(RANGE) && leader_of(&stores).is_some()
            });
            assert_eq!(stores[&victim].snapshots_installed(), 1);
            assert_eq!(stores[&victim].quarantined_ranges(), 0);
            assert!(stores[&victim].all_healthy());
            let l = leader_of(&stores).unwrap();
            assert_ne!(l, victim, "a corrupt leader handed its leadership over");
            assert_eq!(user_data(&stores[&victim]).len(), 40);
            assert_eq!(user_data(&stores[&victim]), user_data(&stores[&l]));
            // It stays healthy, and compaction drops the damaged file.
            for _ in 0..50 {
                stores[&victim].tick();
            }
            assert!(stores[&victim].is_healthy(RANGE));
            for k in 0..6 {
                put(&stores[&l], 100 + k);
                run_until(&stores, &net, || {
                    user_data(&stores[&victim]).len() == 41 + usize::from(k)
                });
                stores[&victim].engine().flush().unwrap();
            }
            assert!(stores[&victim].engine().compact().unwrap() > 0);
            assert!(
                !disks[&victim]
                    .read_dir(Path::new("/lsm"))
                    .unwrap()
                    .contains(&path)
            );
            assert_eq!(user_data(&stores[&victim]).len(), 46);
        }
    }

    /// Flips a bit of the footer of `path`: the file does not open any more.
    fn damage_footer(fs: &SimFileSystem, path: &Path) {
        let file = fs.open(path, OpenMode::Read).unwrap();
        let mut bytes = vec![0; usize::try_from(file.size().unwrap()).unwrap()];
        file.read_exact_at(&mut bytes, 0).unwrap();
        *bytes.last_mut().unwrap() ^= 0x04;
        let mut file = fs.open(path, OpenMode::Truncate).unwrap();
        file.append(&bytes).unwrap();
        file.sync_data().unwrap();
    }

    fn sst_paths(fs: &SimFileSystem) -> Vec<PathBuf> {
        let mut paths = fs.read_dir(Path::new("/lsm")).unwrap();
        paths.retain(|p| p.extension().is_some_and(|e| e == "sst"));
        paths.sort();
        paths
    }

    /// ADR-053 point 5: a node restarts over an SST of user data that does not open. The range
    /// rebuilds itself as for a corrupt block, and the file is compacted away.
    #[test]
    fn nfr_rel_003_a_replica_rebuilds_itself_from_a_damaged_file() {
        let net = Arc::new(Net::default());
        let (disks, mut stores) = flushed_stores(&net);
        let l = leader_of(&stores).unwrap();
        let victim = *stores.keys().find(|id| **id != l).unwrap();
        stores.remove(&victim);
        // Several files, so that the last one holds user data only.
        let compaction = rustegon_storage::compaction::CompactionOptions {
            l0_trigger: 1,
            target_file_size_base: 32 << 10,
            ..Default::default()
        };
        let engine = LsmEngine::open(
            disks[&victim].clone(),
            Path::new("/lsm"),
            EngineOptions {
                compaction,
                ..EngineOptions::default()
            },
        )
        .unwrap();
        assert!(engine.compact().unwrap() > 0);
        drop(engine);
        let files = sst_paths(&disks[&victim]);
        assert!(files.len() > 2, "{files:?}");
        let damaged = files.last().unwrap();
        damage_footer(&disks[&victim], damaged);

        stores.insert(victim, open_on(&net, victim, &disks[&victim]));
        assert!(scan(&stores[&victim]).unwrap_err().is_corruption());
        stores[&victim].tick();
        assert_eq!(stores[&victim].quarantined_ranges(), 1);
        run_until(&stores, &net, || {
            stores[&victim].is_healthy(RANGE) && leader_of(&stores).is_some()
        });
        assert_eq!(stores[&victim].snapshots_installed(), 1);
        let l = leader_of(&stores).unwrap();
        assert_eq!(user_data(&stores[&victim]).len(), 40);
        assert_eq!(user_data(&stores[&victim]), user_data(&stores[&l]));
        assert_eq!(stores[&victim].engine().corrupt_spans().unwrap(), []);
    }

    /// ADR-053 point 6: the damaged file holds the node's own keys, which no leader has. The
    /// range does not open, and the error names the file for the operator.
    #[test]
    fn nfr_rel_003_a_damaged_file_with_the_nodes_own_keys_stops_the_open() {
        let net = Arc::new(Net::default());
        let (disks, mut stores) = flushed_stores(&net);
        stores.remove(&1);
        let files = sst_paths(&disks[&1]);
        assert_eq!(files.len(), 1);
        damage_footer(&disks[&1], &files[0]);
        let Err(e) = try_open_on(&net, 1, &disks[&1]) else {
            panic!("opened over a damaged file");
        };
        let name = files[0].file_name().unwrap().to_str().unwrap();
        assert!(e.to_string().contains(name), "{e}");
    }

    /// NFR-REL-004, ADR-054 point 4: a follower whose volume is almost full takes no entry and
    /// does not campaign; the group commits without it, and it catches up once it has space.
    #[test]
    fn nfr_rel_004_a_follower_without_space_falls_behind_and_catches_up() {
        let net = Arc::new(Net::default());
        let (_disks, stores) = flushed_stores(&net);
        let l = leader_of(&stores).unwrap();
        let full = *stores.keys().find(|id| **id != l).unwrap();
        let other = *stores.keys().find(|id| **id != l && **id != full).unwrap();
        let applied = |id: u64| stores[&id].applied_state(RANGE).applied_index;
        let engine = stores[&full].engine();
        engine.note_disk_space(1, 100);
        let (before, term) = (applied(full), stores[&l].applied_state(RANGE).applied_term);
        // Past the log retention: it will need a snapshot, which is refused too meanwhile.
        for k in 0..20 {
            let end = put(&stores[&l], k).index();
            run_until(&stores, &net, || applied(l) >= end && applied(other) >= end);
        }
        for _ in 0..100 {
            run_until(&stores, &net, || true);
        }
        assert_eq!(applied(full), before, "nothing written");
        assert_eq!(leader_of(&stores), Some(l));
        assert_eq!(stores[&l].applied_state(RANGE).applied_term, term);
        assert!(stores[&full].failure().is_none() && stores[&full].is_healthy(RANGE));

        engine.note_disk_space(100, 50);
        run_until(&stores, &net, || applied(full) >= applied(l));
        assert_eq!(user_data(&stores[&full]), user_data(&stores[&l]));
    }

    /// PD-812 (replication.md §2 "Group commit"): messages that waited together cost the
    /// follower one round of passes, not a log sync each, and leave it where one at a time
    /// would.
    #[test]
    fn pd_812_messages_delivered_together_share_their_log_sync() {
        let net = Arc::new(Net::default());
        let (disks, stores) = flushed_stores(&net);
        let l = leader_of(&stores).unwrap();
        let slow = *stores.keys().find(|id| **id != l).unwrap();
        // Once around, so that the leader streams its appends to every follower.
        let first = put(&stores[&l], 0).index();
        let applied = |id: u64| stores[&id].applied_state(RANGE).applied_index;
        run_until(&stores, &net, || {
            stores.keys().all(|id| applied(*id) >= first)
        });
        let mut waiting = Vec::new();
        for k in 1..=20 {
            put(&stores[&l], k);
            loop {
                let Some(message) = net.0.lock().unwrap().pop_front() else {
                    break;
                };
                if message.to() == slow {
                    waiting.push((RANGE, message));
                } else {
                    stores[&message.to()].step(RANGE, message);
                }
            }
        }
        assert!(waiting.len() >= 20, "{} messages", waiting.len());
        let before = disks[&slow].op_count();
        stores[&slow].step_all(waiting);
        let writes = disks[&slow].op_count() - before;
        // An append and a sync per pass; the commit index may take a second one.
        assert!(writes <= 6, "{writes} file operations");
        run_until(&stores, &net, || applied(slow) >= applied(l));
        assert_eq!(user_data(&stores[&slow]), user_data(&stores[&l]));
    }

    /// ADR-053 point 1: a failed sync of the Raft log is reported with its cause, by the store
    /// it happened to only.
    #[test]
    fn nfr_rel_003_a_failed_log_sync_is_reported() {
        let net = Arc::new(Net::default());
        let (disks, stores) = flushed_stores(&net);
        let l = leader_of(&stores).unwrap();
        let victim = *stores.keys().find(|id| **id != l).unwrap();
        assert!(stores.values().all(|s| s.failure().is_none()));
        disks[&victim].fail_next_syncs(1);
        put(&stores[&l], 1);
        run_until(&stores, &net, || stores[&victim].failure().is_some());
        let cause = stores[&victim].failure().unwrap();
        assert!(cause.contains("Raft log"), "{cause}");
        assert_eq!(stores.values().filter(|s| s.failure().is_some()).count(), 1);
        assert!(!stores[&victim].all_healthy());
    }

    /// ADR-052 point 3: with every copy corrupt nothing is rebuilt from a damaged one, and
    /// nothing is discarded: the range is unavailable and the files are as they were.
    #[test]
    fn nfr_rel_003_with_every_copy_corrupt_no_file_is_touched() {
        let net = Arc::new(Net::default());
        let (disks, stores) = flushed_stores(&net);
        let damaged: BTreeMap<u64, (PathBuf, Vec<u8>)> =
            disks.iter().map(|(&id, fs)| (id, damage(fs))).collect();
        for store in stores.values() {
            assert!(scan(store).unwrap_err().is_corruption());
        }
        let mut rounds = 0;
        run_until(&stores, &net, || {
            rounds += 1;
            rounds > 300
        });
        for (id, store) in &stores {
            assert!(!store.is_healthy(RANGE));
            assert_eq!(store.snapshots_installed(), 0);
            let (path, bytes) = &damaged[id];
            let file = disks[id].open(path, OpenMode::Read).unwrap();
            let mut now = vec![0; bytes.len()];
            file.read_exact_at(&mut now, 0).unwrap();
            assert!(now == *bytes, "the damaged file of node {id} changed");
        }
    }

    /// The parts of a corrupt span no range of the store owns, except where the marks of
    /// removed replicas live (PD-741): only those may be given up.
    #[test]
    fn nfr_rel_003_only_unowned_keys_outside_the_range_id_area_are_given_up() {
        let area = |b: u8| vec![LOCAL_PREFIX, b];
        let owned = [RangeDescriptor::bounded(
            5,
            vec![0x03, 0x20],
            vec![0x03, 0x40],
        )];
        let of = |start: Vec<u8>, end: Vec<u8>| unowned(&(start, end), &owned).unwrap();
        assert_eq!(of(vec![0x03, 0x21], vec![0x03, 0x30]), []);
        assert_eq!(
            of(vec![0x03, 0x10], vec![0x03, 0x50]),
            [
                (vec![0x03, 0x10], vec![0x03, 0x20]),
                (vec![0x03, 0x40], vec![0x03, 0x50])
            ]
        );
        // The whole range-id-local area is kept, whatever range the key is of.
        assert_eq!(
            of(area(LOCAL_RANGE_ID_MARKER), area(LOCAL_RANGE_ID_MARKER + 1)),
            []
        );
        assert_eq!(
            of(area(LOCAL_RANGE_ID_MARKER), area(LOCAL_RANGE_ID_MARKER + 2)),
            [(
                area(LOCAL_RANGE_ID_MARKER + 1),
                area(LOCAL_RANGE_ID_MARKER + 2)
            )]
        );
    }

    /// PD-753: with a snapshot spawner, a leader generates the snapshot a follower needs off
    /// its Raft pass. Until the queued generation runs, the follower has none and the leader
    /// keeps committing with the other follower (its pass is not held); the generation then
    /// reads the engine snapshot taken at the request, and the follower installs it and applies
    /// every entry after it, ending equal to the leader.
    #[test]
    fn pd_753_snapshot_generated_off_the_pass_while_the_leader_keeps_committing() {
        type Job = Box<dyn FnOnce() + Send>;
        let net = Arc::new(Net::default());
        let stores: BTreeMap<u64, Arc<RaftStore>> =
            (1..=3).map(|id| (id, open(&net, id))).collect();
        let queued: Arc<Mutex<Vec<Job>>> = Arc::default();
        for store in stores.values() {
            let queued = Arc::clone(&queued);
            store.set_snapshot_spawner(Arc::new(move |job| locked(&queued).push(job)));
        }
        let leader = || {
            stores
                .iter()
                .find(|(_, s)| s.leads_applied(RANGE))
                .map(|(id, _)| *id)
        };
        run_until(&stores, &net, || leader().is_some());
        let l = leader().unwrap();
        let f = *stores.keys().find(|id| **id != l).unwrap();
        let mut end = 0;
        for k in 0..5 {
            end = put(&stores[&l], k).index();
        }
        let applied = |id: u64| stores[&id].applied_state(RANGE).applied_index;
        run_until(&stores, &net, || {
            stores.keys().all(|&id| applied(id) >= end)
        });
        stores[&f]
            .lock(RANGE)
            .ranges
            .get_mut(&RANGE)
            .unwrap()
            .poisoned = true;
        // The follower asks for a snapshot; the leader queues its generation and goes on.
        for k in 5..10 {
            end = put(&stores[&l], k).index();
        }
        run_until(&stores, &net, || {
            applied(l) >= end && !locked(&queued).is_empty()
        });
        assert!(
            !stores[&f].is_healthy(RANGE),
            "no snapshot before the generation ran"
        );
        assert_eq!(stores[&f].snapshots_installed(), 0);
        let jobs: Vec<Job> = std::mem::take(&mut *locked(&queued));
        for job in jobs {
            job();
        }
        // Writes after the generation's instant reach the follower through its log.
        for k in 10..12 {
            put(&stores[&l], k);
        }
        run_until(&stores, &net, || {
            // Later requests (if the first answer was stale) are queued too: run them.
            let jobs: Vec<Job> = std::mem::take(&mut *locked(&queued));
            for job in jobs {
                job();
            }
            stores[&f].is_healthy(RANGE) && applied(f) == applied(l)
        });
        assert!(stores[&f].snapshots_installed() >= 1);
        assert_eq!(user_data(&stores[&f]).len(), 12);
        assert_eq!(user_data(&stores[&f]), user_data(&stores[&l]));
        assert_eq!(
            stores[&f].applied_state(RANGE),
            stores[&l].applied_state(RANGE)
        );
    }

    /// PD-294: a proposal whose index a snapshot install covers while it waits learns that its
    /// outcome is unknown (`RGN-3002`, not retryable): the snapshot says nothing about the
    /// entry at that index.
    #[test]
    fn fr_con_004_proposal_covered_by_a_snapshot_install_is_outcome_unknown() {
        let net = Arc::new(Net::default());
        let stores: BTreeMap<u64, Arc<RaftStore>> =
            (1..=3).map(|id| (id, open(&net, id))).collect();
        let leader = |except: Option<u64>| {
            stores
                .iter()
                .find(|(id, s)| Some(**id) != except && s.leads_applied(RANGE))
                .map(|(id, _)| *id)
        };
        run_until(&stores, &net, || leader(None).is_some());
        let old = leader(None).unwrap();

        // Cut off, the old leader still appends a proposal it can never commit.
        *net.1.lock().unwrap() = Some(old);
        let lost = put(&stores[&old], 99);
        run_until(&stores, &net, || leader(Some(old)).is_some());
        let new = leader(Some(old)).unwrap();
        // The new leader moves on and purges its log past the lost index (flushed, and the
        // old leader is further behind than the retention).
        let mut end = 0;
        for k in 0..20 {
            end = put(&stores[&new], k).index();
        }
        let applied = |id: u64| stores[&id].applied_state(RANGE).applied_index;
        run_until(&stores, &net, || {
            stores
                .keys()
                .filter(|&&id| id != old)
                .all(|&id| applied(id) >= end)
        });
        for (&id, store) in &stores {
            if id != old {
                store.engine().flush().unwrap();
            }
        }
        // A purge rides with the group's next log write.
        put(&stores[&new], 50);
        run_until(&stores, &net, || {
            stores[&new].log_bounds(RANGE).0 > lost.index()
        });
        assert!(stores[&old].poll(&lost).is_none(), "still waiting");

        // Healed: the old leader can only catch up by a snapshot, which covers its entry.
        *net.1.lock().unwrap() = None;
        let mut outcome = None;
        run_until(&stores, &net, || {
            outcome = outcome.take().or_else(|| stores[&old].poll(&lost));
            outcome.is_some()
        });
        assert_eq!(stores[&old].snapshots_installed(), 1);
        assert!(stores[&old].applied_state(RANGE).applied_index > lost.index());
        match outcome.unwrap() {
            Err(ReplicaError::Log(e)) => {
                assert_eq!(e.code(), ErrorCode::Unavailable, "{e}");
                assert!(!e.retryable(), "{e}");
            }
            other => panic!("expected outcome unknown, got {other:?}"),
        }
        assert!(
            !user_data(&stores[&old])
                .iter()
                .any(|(k, _)| k == &[0x03, b'k', 99])
        );
    }

    /// Three nodes with leader `l` elected, every node at the same applied index after five
    /// puts.
    fn three_with_leader(
        net: &Arc<Net>,
        disks: &BTreeMap<u64, Arc<SimFileSystem>>,
    ) -> (BTreeMap<u64, Arc<RaftStore>>, u64) {
        let stores: BTreeMap<u64, Arc<RaftStore>> = disks
            .iter()
            .map(|(id, fs)| (*id, open_on(net, *id, fs)))
            .collect();
        let leader = || {
            stores
                .iter()
                .find(|(_, s)| s.leads_applied(RANGE))
                .map(|(id, _)| *id)
        };
        run_until(&stores, net, || leader().is_some());
        let l = leader().unwrap();
        let mut end = 0;
        for k in 0..5 {
            end = put(&stores[&l], k).index();
        }
        run_until(&stores, net, || {
            stores
                .values()
                .all(|s| s.applied_state(RANGE).applied_index >= end)
        });
        (stores, l)
    }

    fn disks() -> BTreeMap<u64, Arc<SimFileSystem>> {
        (1..=3)
            .map(|id| (id, Arc::new(SimFileSystem::new())))
            .collect()
    }

    /// PD-310 (b): a leader whose range was poisoned by an apply failure hands its leadership
    /// to the voter closest to its log, then asks the new leader for a snapshot like any
    /// poisoned follower, and is healthy again with every entry it skipped, without a reopen.
    #[test]
    fn fr_rep_001_poisoned_leader_steps_down_and_recovers_through_a_requested_snapshot() {
        let net = Arc::new(Net::default());
        let (stores, l) = three_with_leader(&net, &disks());
        // What an entry failing to apply on the leader leaves behind (the `apply` error branch).
        stores[&l]
            .lock(RANGE)
            .ranges
            .get_mut(&RANGE)
            .unwrap()
            .poisoned = true;
        assert!(!stores[&l].is_healthy(RANGE));
        let other_leads = || {
            stores
                .iter()
                .find(|(id, s)| **id != l && s.leads_applied(RANGE))
                .map(|(id, _)| *id)
        };
        run_until(&stores, &net, || other_leads().is_some());
        let n = other_leads().unwrap();
        for k in 5..10 {
            put(&stores[&n], k);
        }
        let applied = |id: u64| stores[&id].applied_state(RANGE);
        run_until(&stores, &net, || {
            stores[&l].is_healthy(RANGE) && applied(l) == applied(n)
        });
        assert_eq!(stores[&l].snapshots_installed(), 1);
        assert_eq!(user_data(&stores[&l]).len(), 10);
        assert_eq!(user_data(&stores[&l]), user_data(&stores[&n]));
    }

    /// PD-310 (c): a snapshot whose install fails on the receiver's disk (an `EIO` injected by
    /// the simulated file system into the ingest) closes and reopens that range alone: the
    /// store is not failed, the log is left exactly as it was, and the next snapshot catches
    /// the range up. The leader generates past a tiny threshold into a staging file, so the
    /// payload also travels from that file (PD-296, leader side).
    #[test]
    fn fr_rep_001_failed_snapshot_install_reopens_only_the_range() {
        let net = Arc::new(Net::default());
        let disks = disks();
        let (stores, l) = three_with_leader(&net, &disks);
        for (id, store) in &stores {
            let dir = Path::new("/staging");
            rustegon_sim_api::FileSystem::create_dir_all(&*disks[id], dir).unwrap();
            store.set_snapshot_staging(SnapshotStaging {
                fs: disks[id].clone(),
                rng: Arc::new(rustegon_sim::workload::rng::SimRng::new(*id)),
                dir: dir.to_path_buf(),
                threshold: 1,
            });
        }
        let f = *stores.keys().find(|id| **id != l).unwrap();
        // Cut off, the follower falls behind the leader's retention; both flush, so the leader
        // purges past it.
        *net.1.lock().unwrap() = Some(f);
        let mut end = 0;
        for k in 10..30 {
            end = put(&stores[&l], k).index();
        }
        let applied = |id: u64| stores[&id].applied_state(RANGE).applied_index;
        run_until(&stores, &net, || {
            stores
                .keys()
                .filter(|&&id| id != f)
                .all(|&id| applied(id) >= end)
        });
        for store in stores.values() {
            store.engine().flush().unwrap();
        }
        put(&stores[&l], 50);
        run_until(&stores, &net, || {
            stores[&l].log_bounds(RANGE).0 > applied(f)
        });
        *net.1.lock().unwrap() = None;

        // The first snapshot for `f` meets the fault; the log bounds it had before.
        let mut faulted = None;
        let mut checked = false;
        run_until_with(
            &stores,
            &net,
            |message, before| {
                if message.to() != f {
                    return;
                }
                if before && faulted.is_none() {
                    // The install's ingest meets the next append first (it runs before the
                    // pass writes its batch).
                    disks[&f].fail_next_appends(1);
                    faulted = Some(stores[&f].log_bounds(RANGE));
                } else if !before && !checked {
                    checked = true;
                    disks[&f].fail_next_appends(0);
                    assert_eq!(stores[&f].snapshot_installs_failed(), 1);
                    assert_eq!(stores[&f].snapshots_installed(), 0);
                    // The group's half cycle was not written; the range reopened at once.
                    assert_eq!(Some(stores[&f].log_bounds(RANGE)), faulted);
                    assert!(stores[&f].is_healthy(RANGE), "reopened, not failed");
                }
            },
            || stores[&f].snapshots_installed() == 1 && applied(f) == applied(l),
        );
        assert_eq!(stores[&f].snapshot_installs_failed(), 1);
        assert!(stores[&f].is_healthy(RANGE));
        assert!(!stores[&f].lock(RANGE).failed, "the store was never failed");
        assert!(
            stores[&l].snapshots_staged() >= 2,
            "both payloads were staged"
        );
        assert_eq!(user_data(&stores[&f]), user_data(&stores[&l]));
        // Every staging file went with its last handle.
        for disk in disks.values() {
            let left = rustegon_sim_api::FileSystem::read_dir(&**disk, Path::new("/staging"));
            assert_eq!(left.unwrap(), Vec::<std::path::PathBuf>::new());
        }
        // The range goes on: a new write reaches it.
        let last = put(&stores[&l], 60).index();
        run_until(&stores, &net, || applied(f) >= last);
    }
}
