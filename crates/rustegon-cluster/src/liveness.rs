// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Node liveness (distributed-architecture.md §2 "Liveness (authoritative)"; FR-REP-002,
//! FR-OPS-005; PD-630…PD-634).
//!
//! Every node keeps one **liveness record** in the system keyspace of range 1
//! (`0x02 'l' node_id`, `/sys/liveness`) and heartbeats it every [`HEARTBEAT_INTERVAL`] (1.5 s)
//! with an expiration [`LIVENESS_EXPIRY`] (3 s) ahead of its clock (DEC-038, ADR-045: the 4.5 s /
//! 9 s of the first version made an epoch-lease failover miss FR-REP-004's 4.5 s). The record carries an
//! **epoch**: the incarnation of the node the record speaks for. The writes are ordinary
//! serializable transactions on range 1 (`rustegon-engine` `embedded/liveness.rs`), so they
//! are routed to range 1's leaseholder from any node and follow its lease when it moves.
//!
//! **Epoch rules** (pure functions here, applied inside those transactions):
//! - a node that holds no epoch (just started, or it lost its epoch) heartbeats with
//!   `epoch = stored + 1` (1 for a new record): every incarnation has its own epoch, higher
//!   than every earlier one ([`heartbeat_record`]);
//! - a node that holds epoch `e` extends its expiration only while the stored epoch is still
//!   `e`; otherwise the heartbeat is refused (`RGN-2009`, `reason = liveness_epoch_changed`) and
//!   the node drops `e` ([`NodeLiveness::lose_epoch`]): nothing may be done under it any more;
//! - another node may increment the epoch of a node whose record **expired** by the
//!   incrementer's clock (conditional on the epoch it saw), never of a live one
//!   ([`increment_epoch_record`], `RGN-2009`, `reason = node_live`). Once incremented, the old
//!   incarnation can no longer heartbeat under its epoch.
//!
//! **Epoch leases** (ADR-045, replication.md §4 "Epoch leases"): every range but the one
//! holding these records ([`holds_liveness`]) serves under a lease tied to its holder's epoch.
//! The holder serves while it holds the epoch, up to its own record's expiration
//! ([`NodeLiveness::own_lease_until`]); another node takes such a lease over only once the
//! epoch ended ([`NodeLiveness::epoch_lease`]): incremented by an incrementer that found the
//! record expired, or replaced by the holder's next incarnation.
//!
//! **Liveness record v1** (persisted: changes only per implementation-rules.md §6; fixture
//! `tests/fixtures/formats/liveness/1/record.bin`), big endian, 31 bytes: `version u8 (= 1) ‖
//! node_id u64 ‖ epoch u64 ‖ expiration (wall u64 ‖ logical u32) ‖ draining u8 (0|1) ‖
//! membership u8 (0 active, 1 decommissioning, 2 decommissioned)`. Decoders refuse every other
//! shape (`RGN-5002`) and never panic. `draining` and `membership` are carried by heartbeats
//! unchanged; drain and decommission (a later lane) set them.
//!
//! **Status** ([`LivenessRecord::status`]) of a record at a clock reading `now`: *live* while
//! `now < expiration`; *suspect* once expired; *dead* once expired for at least
//! `time_until_store_dead` ([`DEFAULT_TIME_UNTIL_STORE_DEAD`], 5 min, `cluster.time_until_store_dead_secs`),
//! after which the allocator re-creates the node's replicas elsewhere (FR-REP-002).
//!
//! [`NodeLiveness`] is the node's view of every record, refreshed by its heartbeat loop: the API
//! of the allocator, replica GC and drain/decommission (`is_live`, `epoch`, `status`, `list`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, UNIX_EPOCH},
};

use rustegon_common::{Error, ErrorCode};
use rustegon_doc::keyspace::NS_SYSTEM;
use rustegon_mvcc::Timestamp;
use rustegon_sim_api::Clock;

/// Format version of a persisted liveness record.
pub const LIVENESS_FORMAT_VERSION: u8 = 1;
/// System sub-namespace byte of the liveness records (`0x02 'l'`, database-engine.md §2.5).
pub const LIVENESS_SUBSPACE: u8 = b'l';
/// Encoded size of a liveness record v1.
pub const LIVENESS_ENCODED_LEN: usize = 1 + 8 + 8 + Timestamp::ENCODED_LEN + 1 + 1;
/// How far ahead of its clock a heartbeat sets the expiration (distributed-architecture.md §2;
/// DEC-038, ADR-045). A constant, the same on every node: the take-over bound of
/// [`NodeLiveness::epoch_lease`] after a restart relies on every heartbeat's expiration being
/// at most this far ahead of its writer's clock.
pub const LIVENESS_EXPIRY: Duration = Duration::from_secs(3);
/// Period of a node's heartbeats: half the expiry, so one lost round does not expire it.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_millis(1500);
/// Default `cluster.time_until_store_dead_secs`: a node expired this long is dead (§2 "Dead
/// store", FR-REP-002).
pub const DEFAULT_TIME_UNTIL_STORE_DEAD: Duration = Duration::from_secs(300);

/// `0x02 'l'`: every liveness record starts with it.
pub const LIVENESS_PREFIX: [u8; 2] = [NS_SYSTEM, LIVENESS_SUBSPACE];

/// Whether the range `[start, end)` (empty = unbounded on that side) holds liveness records:
/// such a range keeps expiration leases (v1) for good, since an epoch lease of it would depend
/// on itself (ADR-045 "Scope").
#[must_use]
pub fn holds_liveness(start: &[u8], end: &[u8]) -> bool {
    let past: [u8; 2] = [NS_SYSTEM, LIVENESS_SUBSPACE + 1];
    start < past.as_slice() && (end.is_empty() || end > LIVENESS_PREFIX.as_slice())
}

/// The system key of node `node_id`'s record: `0x02 'l' node_id(u64 BE)`.
#[must_use]
pub fn liveness_key(node_id: u64) -> Vec<u8> {
    let mut key = LIVENESS_PREFIX.to_vec();
    key.extend(node_id.to_be_bytes());
    key
}

/// Where a node stands in the cluster (FR-OPS-005); set by decommission, carried by heartbeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodeMembership {
    /// A member.
    #[default]
    Active,
    /// Its replicas are being moved away.
    Decommissioning,
    /// Empty and out of the cluster: it may not rejoin.
    Decommissioned,
}

impl NodeMembership {
    fn byte(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Decommissioning => 1,
            Self::Decommissioned => 2,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Active),
            1 => Some(Self::Decommissioning),
            2 => Some(Self::Decommissioned),
            _ => None,
        }
    }

    /// Lowercase name, as the REST API shows it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Decommissioning => "decommissioning",
            Self::Decommissioned => "decommissioned",
        }
    }
}

/// A node's liveness as a reader sees it at a clock reading (module docs, "Status").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LivenessStatus {
    /// Its record has not expired.
    Live,
    /// Expired, for less than `time_until_store_dead`: its replicas are kept.
    Suspect,
    /// Expired for `time_until_store_dead` or longer: its replicas are replaced.
    Dead,
}

impl LivenessStatus {
    /// Lowercase name, as the REST API shows it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Suspect => "suspect",
            Self::Dead => "dead",
        }
    }
}

/// One node's liveness record (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessRecord {
    /// The node.
    pub node_id: u64,
    /// The node's incarnation: grows at every start and at every increment by another node.
    pub epoch: u64,
    /// The node is live before this time (its own clock at the heartbeat + the expiry).
    pub expiration: Timestamp,
    /// The node is draining (leases moving away; set by drain).
    pub draining: bool,
    /// Where the node stands (set by decommission).
    pub membership: NodeMembership,
}

fn corrupt() -> Error {
    Error::new(ErrorCode::StorageCorruption, "undecodable liveness record")
}

impl LivenessRecord {
    /// Encodes the record (module docs).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LIVENESS_ENCODED_LEN);
        out.push(LIVENESS_FORMAT_VERSION);
        out.extend(self.node_id.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.expiration.to_be_bytes());
        out.push(u8::from(self.draining));
        out.push(self.membership.byte());
        out
    }

    /// Decodes a v1 record.
    ///
    /// # Errors
    /// `RGN-5002` for anything but a well-formed v1 record (never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&version, rest) = bytes.split_first().ok_or_else(corrupt)?;
        let (node_id, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let (epoch, rest) = rest.split_first_chunk::<8>().ok_or_else(corrupt)?;
        let (expiration, rest) = rest
            .split_first_chunk::<{ Timestamp::ENCODED_LEN }>()
            .ok_or_else(corrupt)?;
        let [draining, membership] = rest else {
            return Err(corrupt());
        };
        let record = Self {
            node_id: u64::from_be_bytes(*node_id),
            epoch: u64::from_be_bytes(*epoch),
            expiration: Timestamp::from_be_bytes(*expiration),
            draining: match draining {
                0 => false,
                1 => true,
                _ => return Err(corrupt()),
            },
            membership: NodeMembership::from_byte(*membership).ok_or_else(corrupt)?,
        };
        if version != LIVENESS_FORMAT_VERSION || record.node_id == 0 || record.epoch == 0 {
            return Err(corrupt());
        }
        Ok(record)
    }

    /// Whether the node is live at `now` (a reader's clock): `now < expiration`.
    #[must_use]
    pub fn is_live(&self, now: Timestamp) -> bool {
        now < self.expiration
    }

    /// The status at `now` (module docs, "Status").
    #[must_use]
    pub fn status(&self, now: Timestamp, dead_after: Duration) -> LivenessStatus {
        if self.is_live(now) {
            LivenessStatus::Live
        } else if now < after(self.expiration, dead_after) {
            LivenessStatus::Suspect
        } else {
            LivenessStatus::Dead
        }
    }
}

/// `ts` moved `d` later (saturating).
fn after(ts: Timestamp, d: Duration) -> Timestamp {
    let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    Timestamp::new(ts.wall.saturating_add(nanos), ts.logical)
}

/// `clock`'s physical reading as a timestamp (logical 0): the time liveness is judged by.
#[must_use]
pub fn wall_now(clock: &dyn Clock) -> Timestamp {
    let nanos = clock
        .wall()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    Timestamp::new(nanos, 0)
}

/// The refusal of an operation whose epoch is not the stored one any more.
fn epoch_changed(node_id: u64, stored: u64, expected: u64) -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        format!(
            "the liveness epoch of node {node_id} is {stored}, not {expected}: it was \
             incremented meanwhile"
        ),
    )
    .with_detail("reason", "liveness_epoch_changed")
    .with_detail("epoch", stored.to_string())
}

/// The record node `node_id`'s heartbeat writes over `stored` at its clock reading `now`
/// (module docs, "Epoch rules"). `held`: the epoch the node holds, `None` when it holds none
/// (then the heartbeat starts a new incarnation, `stored + 1`).
///
/// # Errors
/// `RGN-2009` (`reason = liveness_epoch_changed`, the stored epoch in `epoch`) when the node
/// holds an epoch that is not the stored one, or its record is gone.
pub fn heartbeat_record(
    stored: Option<&LivenessRecord>,
    node_id: u64,
    held: Option<u64>,
    now: Timestamp,
    expiry: Duration,
) -> Result<LivenessRecord, Error> {
    let expiration = after(now, expiry);
    match (held, stored) {
        (None, None) => Ok(LivenessRecord {
            node_id,
            epoch: 1,
            expiration,
            draining: false,
            membership: NodeMembership::Active,
        }),
        // A decommissioned node never rejoins (FR-OPS-005, PD-701): its next incarnation gets
        // no epoch, so it holds no epoch lease and serves nothing.
        (None, Some(s)) if s.membership == NodeMembership::Decommissioned => {
            Err(decommissioned(node_id))
        }
        (None, Some(s)) => Ok(LivenessRecord {
            epoch: s.epoch.saturating_add(1),
            // A record extended by an earlier incarnation never moves back.
            expiration: expiration.max(s.expiration),
            // A drain ends with the incarnation it was asked of (a rolling upgrade drains,
            // stops, upgrades and starts the node, which then serves again; PD-701); a
            // decommission does not (`membership` is kept).
            draining: false,
            ..*s
        }),
        (Some(e), Some(s)) if s.epoch == e => Ok(LivenessRecord {
            expiration: expiration.max(s.expiration),
            ..*s
        }),
        (Some(e), Some(s)) => Err(epoch_changed(node_id, s.epoch, e)),
        (Some(e), None) => Err(epoch_changed(node_id, 0, e)),
    }
}

/// The record that ends incarnation `expected` of node `target`, written by another node at
/// its clock reading `now` (module docs, "Epoch rules"): the same record with `epoch + 1`.
///
/// # Errors
/// `RGN-1030` for a node without a record; `RGN-2009` with `reason = liveness_epoch_changed`
/// when the stored epoch is not `expected` (incremented by someone else, or the node
/// restarted), `reason = node_live` while the record has not expired at `now`.
pub fn increment_epoch_record(
    stored: Option<&LivenessRecord>,
    target: u64,
    expected: u64,
    now: Timestamp,
) -> Result<LivenessRecord, Error> {
    let stored = stored.ok_or_else(|| {
        Error::new(
            ErrorCode::NotFound,
            format!("node {target} has no liveness record"),
        )
        .with_detail("resource", format!("node:{target}"))
    })?;
    if stored.epoch != expected {
        return Err(epoch_changed(target, stored.epoch, expected));
    }
    if stored.is_live(now) {
        return Err(Error::new(
            ErrorCode::PreconditionFailed,
            format!(
                "node {target} is live (its record expires at {}): its epoch cannot be \
                 incremented",
                stored.expiration
            ),
        )
        .with_detail("reason", "node_live"));
    }
    Ok(LivenessRecord {
        epoch: stored.epoch.saturating_add(1),
        ..*stored
    })
}

fn no_record(node_id: u64) -> Error {
    Error::new(
        ErrorCode::NotFound,
        format!("node {node_id} has no liveness record"),
    )
    .with_detail("resource", format!("node:{node_id}"))
}

fn decommissioned(node_id: u64) -> Error {
    Error::new(
        ErrorCode::PreconditionFailed,
        format!("node {node_id} is decommissioned"),
    )
    .with_detail("reason", "decommissioned")
}

/// The record that starts draining node `node_id` (FR-OPS-005, PD-701): the same record with
/// `draining` set; idempotent. Epoch and expiration are kept, so a drain never interferes with
/// the node's heartbeats (a heartbeat keeps `draining` within an incarnation).
///
/// # Errors
/// `RGN-1030` for a node without a record (it never started); `RGN-2009` (`reason =
/// decommissioned`) for a decommissioned node.
pub fn drain_record(
    stored: Option<&LivenessRecord>,
    node_id: u64,
) -> Result<LivenessRecord, Error> {
    let stored = stored.ok_or_else(|| no_record(node_id))?;
    if stored.membership == NodeMembership::Decommissioned {
        return Err(decommissioned(node_id));
    }
    Ok(LivenessRecord {
        draining: true,
        ..*stored
    })
}

/// The record that ends node `node_id`'s drain (FR-OPS-005, PD-701): the same record with
/// `draining` cleared; idempotent. Epoch and expiration are kept, so a view that saw the drain
/// with the same expiration keeps it until the node's next heartbeat (`merge` orders a drained
/// record above an equal undrained one, PD-732): the drain ends within a heartbeat interval.
///
/// # Errors
/// `RGN-1030` for a node without a record; `RGN-2009` (`reason = decommissioned`) for a
/// decommissioned node, (`reason = invalid_transition`) for a decommissioning one (its drain is
/// part of the decommission).
pub fn undrain_record(
    stored: Option<&LivenessRecord>,
    node_id: u64,
) -> Result<LivenessRecord, Error> {
    let stored = stored.ok_or_else(|| no_record(node_id))?;
    match stored.membership {
        NodeMembership::Active => Ok(LivenessRecord {
            draining: false,
            ..*stored
        }),
        NodeMembership::Decommissioned => Err(decommissioned(node_id)),
        NodeMembership::Decommissioning => Err(Error::new(
            ErrorCode::PreconditionFailed,
            format!("node {node_id} is decommissioning: its drain cannot end"),
        )
        .with_detail("reason", "invalid_transition")),
    }
}

/// The record that moves node `node_id` to `to` (FR-OPS-005, PD-701): `active →
/// decommissioning` (which also drains it), `decommissioning → decommissioned` (once it holds
/// no replica, checked by the caller), the same state again (idempotent). Nothing leaves
/// `decommissioned`.
///
/// # Errors
/// `RGN-1030` for a node without a record; `RGN-2009` (`reason = decommissioned`) to leave
/// `decommissioned`, (`reason = invalid_transition`) for any other move.
pub fn membership_record(
    stored: Option<&LivenessRecord>,
    node_id: u64,
    to: NodeMembership,
) -> Result<LivenessRecord, Error> {
    use NodeMembership::{Active, Decommissioned, Decommissioning};
    let stored = stored.ok_or_else(|| no_record(node_id))?;
    match (stored.membership, to) {
        (from, to) if from == to => Ok(*stored),
        (Decommissioned, _) => Err(decommissioned(node_id)),
        (Active, Decommissioning) => Ok(LivenessRecord {
            membership: Decommissioning,
            draining: true,
            ..*stored
        }),
        (Decommissioning, Decommissioned) => Ok(LivenessRecord {
            membership: Decommissioned,
            ..*stored
        }),
        (from, to) => Err(Error::new(
            ErrorCode::PreconditionFailed,
            format!(
                "node {node_id} cannot go from {} to {}",
                from.as_str(),
                to.as_str()
            ),
        )
        .with_detail("reason", "invalid_transition")),
    }
}

/// How a node runs its liveness (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LivenessOptions {
    /// How far ahead a heartbeat sets the expiration ([`LIVENESS_EXPIRY`]).
    pub expiry: Duration,
    /// Period of the heartbeats ([`HEARTBEAT_INTERVAL`]).
    pub heartbeat_interval: Duration,
    /// Expired this long, a node is dead (`cluster.time_until_store_dead_secs`).
    pub dead_after: Duration,
}

impl Default for LivenessOptions {
    fn default() -> Self {
        Self {
            expiry: LIVENESS_EXPIRY,
            heartbeat_interval: HEARTBEAT_INTERVAL,
            dead_after: DEFAULT_TIME_UNTIL_STORE_DEAD,
        }
    }
}

/// One node of [`NodeLiveness::list`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeStatus {
    /// Its record as last seen.
    pub record: LivenessRecord,
    /// Its status at the time of the call.
    pub status: LivenessStatus,
}

#[derive(Debug, Default)]
struct View {
    records: BTreeMap<u64, LivenessRecord>,
    held: Option<u64>,
    /// Per node, the epoch of its record when this view first saw that epoch, and this node's
    /// clock reading then ([`NodeLiveness::epoch_lease`]).
    seen: BTreeMap<u64, (u64, Timestamp)>,
}

/// Where another node's epoch lease stands in this node's view ([`NodeLiveness::epoch_lease`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochLeaseState {
    /// The holder's record of that epoch, live by this node's clock until this expiration:
    /// nobody may take the lease.
    Live(Timestamp),
    /// The holder's record of that epoch expired by this node's clock: its epoch may be
    /// incremented ([`increment_epoch_record`]), the lease taken over only after that.
    Expired,
    /// The epoch ended (incremented, or the holder restarted): the lease may be taken over once
    /// both clocks of the taker are at or past this bound, starting at or above it.
    Ended(Timestamp),
    /// No record of that epoch seen yet (no record, or an older one): nothing to do but wait
    /// for the view to catch up.
    Unknown,
}

/// This node's view of the liveness records (module docs): what its last heartbeat and its
/// last refresh read from range 1, judged by its own clock at each call. The API the
/// allocator, replica GC and drain/decommission use; a stale view (at most one heartbeat
/// interval while range 1 answers) only delays their decisions, it never authorises an epoch
/// increment, which re-checks the record in its transaction.
pub struct NodeLiveness {
    node_id: u64,
    options: LivenessOptions,
    clock: Arc<dyn Clock>,
    view: Mutex<View>,
}

impl std::fmt::Debug for NodeLiveness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeLiveness")
            .field("node_id", &self.node_id)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl NodeLiveness {
    /// The view of node `node_id`, judging expirations by `clock`.
    #[must_use]
    pub fn new(node_id: u64, options: LivenessOptions, clock: Arc<dyn Clock>) -> Self {
        Self {
            node_id,
            options,
            clock,
            view: Mutex::new(View::default()),
        }
    }

    fn view(&self) -> std::sync::MutexGuard<'_, View> {
        // Plain data, updated in single assignments: poison carries no information.
        self.view.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// This node's id.
    #[must_use]
    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    /// The options.
    #[must_use]
    pub fn options(&self) -> LivenessOptions {
        self.options
    }

    /// The clock reading liveness is judged by now.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        wall_now(self.clock.as_ref())
    }

    /// The epoch this node holds: `None` before its first heartbeat and after it lost its
    /// epoch. Work tied to an epoch must check it is still held ([`Self::check_epoch`]).
    #[must_use]
    pub fn held_epoch(&self) -> Option<u64> {
        self.view().held
    }

    /// Ok while this node holds `epoch` and its own record is live by its clock; `RGN-2009`
    /// (`reason = liveness_epoch_changed`) otherwise: nothing may be done under an epoch the
    /// node no longer holds.
    ///
    /// # Errors
    /// As above.
    pub fn check_epoch(&self, epoch: u64) -> Result<(), Error> {
        let now = self.now();
        let view = self.view();
        let live = view
            .records
            .get(&self.node_id)
            .is_some_and(|r| r.epoch == epoch && r.is_live(now));
        if view.held == Some(epoch) && live {
            return Ok(());
        }
        Err(epoch_changed(self.node_id, view.held.unwrap_or(0), epoch))
    }

    /// Records this node's committed heartbeat: it holds `record.epoch` from now on.
    pub fn heartbeat_committed(&self, record: LivenessRecord) {
        let now = self.now();
        let mut view = self.view();
        view.held = Some(record.epoch);
        merge(&mut view, record, now);
    }

    /// Until when this node may serve under an epoch lease of `epoch` (ADR-045 "Validity at
    /// the holder"): its own record's expiration as its last committed heartbeat wrote it,
    /// while it holds `epoch` and that record is of `epoch`; `None` otherwise. The caller
    /// serves only while `max(HLC now, read ts) + max_clock_offset` is below it.
    ///
    /// Why that is safe: nobody takes the lease before the epoch ended, i.e. before some node
    /// found the record expired by its physical clock and incremented it, or before the
    /// holder's next incarnation replaced it ([`Self::epoch_lease`]); records never move back,
    /// and once incremented no heartbeat of `epoch` commits, so the expiration seen here is at
    /// most the one the incrementer found passed. With clocks within `max_clock_offset`, this
    /// node's clock then reads at least `expiration − max_clock_offset`: it stopped serving.
    #[must_use]
    pub fn own_lease_until(&self, epoch: u64) -> Option<Timestamp> {
        let view = self.view();
        let record = view.records.get(&self.node_id)?;
        (view.held == Some(epoch) && record.epoch == epoch).then_some(record.expiration)
    }

    /// Where a lease of `holder` under `epoch` stands in this view (ADR-045 "Take-over"):
    /// [`EpochLeaseState`].
    ///
    /// The bound of [`EpochLeaseState::Ended`] is the smaller of two upper bounds of the last
    /// expiration `X` written under `epoch`, past which every read the holder served under it
    /// lies (it served below `X − max_clock_offset` by its clock):
    /// - the expiration of the record of the later epoch: an increment keeps `X`, a heartbeat
    ///   of a new incarnation writes `max(X, now + expiry)`; records never move back;
    /// - `seen + expiry + max_clock_offset`, `seen` this node's clock when its view first saw an
    ///   epoch above `epoch`: `X` was written by a heartbeat evaluated before the record of the
    ///   later epoch committed, which is before this view saw it, at a clock of the holder at
    ///   most `max_clock_offset` ahead of this node's, plus [`LIVENESS_EXPIRY`] (a constant of
    ///   every node). This one bounds the wait when the holder restarted and keeps its new
    ///   record live.
    #[must_use]
    pub fn epoch_lease(
        &self,
        holder: u64,
        epoch: u64,
        max_clock_offset: Duration,
    ) -> EpochLeaseState {
        let now = self.now();
        let view = self.view();
        let Some(record) = view.records.get(&holder) else {
            return EpochLeaseState::Unknown;
        };
        if record.epoch < epoch {
            return EpochLeaseState::Unknown;
        }
        if record.epoch == epoch {
            return if record.is_live(now) {
                EpochLeaseState::Live(record.expiration)
            } else {
                EpochLeaseState::Expired
            };
        }
        // The view records when it first saw the current epoch; a later epoch than `epoch`
        // was seen then at the latest, so that reading bounds `X` as well.
        let seen = view.seen.get(&holder).map_or(now, |&(_, at)| at).min(now);
        let by_clock = after(after(seen, self.options.expiry), max_clock_offset);
        EpochLeaseState::Ended(record.expiration.min(by_clock))
    }

    /// This node lost its epoch (a heartbeat found it incremented): it holds none until its
    /// next heartbeat starts a new incarnation.
    pub fn lose_epoch(&self) {
        self.view().held = None;
    }

    /// Merges records read from range 1 (a refresh, an epoch increment).
    pub fn observe(&self, records: impl IntoIterator<Item = LivenessRecord>) {
        let now = self.now();
        let mut view = self.view();
        for record in records {
            merge(&mut view, record, now);
        }
    }

    /// Whether node `node_id` is live by this node's clock (false without a record).
    #[must_use]
    pub fn is_live(&self, node_id: u64) -> bool {
        let now = self.now();
        self.view()
            .records
            .get(&node_id)
            .is_some_and(|r| r.is_live(now))
    }

    /// Node `node_id`'s epoch as last seen.
    #[must_use]
    pub fn epoch(&self, node_id: u64) -> Option<u64> {
        self.view().records.get(&node_id).map(|r| r.epoch)
    }

    /// Node `node_id`'s record as last seen.
    #[must_use]
    pub fn record(&self, node_id: u64) -> Option<LivenessRecord> {
        self.view().records.get(&node_id).copied()
    }

    /// Node `node_id`'s status now (`None` without a record).
    #[must_use]
    pub fn status(&self, node_id: u64) -> Option<LivenessStatus> {
        let now = self.now();
        self.view()
            .records
            .get(&node_id)
            .map(|r| r.status(now, self.options.dead_after))
    }

    /// Every node with a record, by node id, with its status now.
    #[must_use]
    pub fn list(&self) -> Vec<NodeStatus> {
        let now = self.now();
        self.view()
            .records
            .values()
            .map(|r| NodeStatus {
                record: *r,
                status: r.status(now, self.options.dead_after),
            })
            .collect()
    }
}

/// Keeps the newer of two sightings of a node's record: records only move forward (higher
/// epoch, then later expiration), so an older read arriving late never hides a newer one.
/// Notes `now` as the time a higher epoch was first seen (`View::seen`).
///
/// Equal `(epoch, expiration)` is broken by `membership`, then `draining` (PD-732, DEC-039): a
/// drain write copies epoch and expiration from the heartbeat it read, so a delayed copy of that
/// heartbeat would otherwise hide the drain until the next one. Safe because within one epoch
/// both only advance: `membership` is monotonic and `heartbeat_record` clears `draining` only
/// on a new incarnation, i.e. a new epoch. The tie-break never changes the epoch, so `seen` is
/// unaffected.
fn merge(view: &mut View, record: LivenessRecord, now: Timestamp) {
    let key = |r: &LivenessRecord| (r.epoch, r.expiration, r.membership.byte(), r.draining);
    let newer = |old: &LivenessRecord| key(&record) >= key(old);
    match view.records.get(&record.node_id) {
        Some(old) if !newer(old) => {}
        _ => {
            if view
                .seen
                .get(&record.node_id)
                .is_none_or(|&(epoch, _)| epoch < record.epoch)
            {
                view.seen.insert(record.node_id, (record.epoch, now));
            }
            view.records.insert(record.node_id, record);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const S: u64 = 1_000_000_000;

    fn record() -> LivenessRecord {
        LivenessRecord {
            node_id: 3,
            epoch: 7,
            expiration: Timestamp::new(1_700_000_009 * S, 2),
            draining: true,
            membership: NodeMembership::Decommissioning,
        }
    }

    /// TC-REP-019: the record v1 round trips against its fixture and every damage is refused.
    #[test]
    fn tc_rep_019_liveness_record_v1_round_trips_and_refuses_damage() {
        let record = record();
        // Persisted: a fixture, never changed (implementation-rules.md §6).
        let fixture: &[u8] = include_bytes!("../tests/fixtures/formats/liveness/1/record.bin");
        assert_eq!(record.encode(), fixture);
        assert_eq!(fixture.len(), LIVENESS_ENCODED_LEN);
        assert_eq!(LivenessRecord::decode(fixture).unwrap(), record);
        for cut in 0..fixture.len() {
            let err = LivenessRecord::decode(&fixture[..cut]).unwrap_err();
            assert_eq!(err.code(), ErrorCode::StorageCorruption, "cut {cut}");
        }
        assert!(LivenessRecord::decode(&[fixture, &[0][..]].concat()).is_err());
        let damaged = |at: usize, byte: u8| {
            let mut bytes = fixture.to_vec();
            bytes[at] = byte;
            LivenessRecord::decode(&bytes)
        };
        assert!(damaged(0, 2).is_err(), "unknown version");
        assert!(damaged(29, 2).is_err(), "draining neither 0 nor 1");
        assert!(damaged(30, 3).is_err(), "unknown membership");
        for bad in [
            LivenessRecord {
                node_id: 0,
                ..record
            },
            LivenessRecord { epoch: 0, ..record },
        ] {
            assert!(LivenessRecord::decode(&bad.encode()).is_err(), "{bad:?}");
        }
        for m in [
            NodeMembership::Active,
            NodeMembership::Decommissioning,
            NodeMembership::Decommissioned,
        ] {
            let r = LivenessRecord {
                membership: m,
                draining: false,
                ..record
            };
            assert_eq!(LivenessRecord::decode(&r.encode()).unwrap(), r);
        }
        assert_eq!(liveness_key(0x0102), [0x02, b'l', 0, 0, 0, 0, 0, 0, 1, 2]);
    }

    /// TC-REP-019, FR-REP-002: live before the expiration, suspect after it, dead once expired
    /// for `time_until_store_dead`.
    #[test]
    fn tc_rep_019_status_follows_the_expiration_and_the_dead_time() {
        let r = LivenessRecord {
            expiration: Timestamp::new(100 * S, 0),
            ..record()
        };
        let dead = Duration::from_secs(300);
        let at = |secs: u64, logical| Timestamp::new(secs * S, logical);
        assert_eq!(r.status(at(99, 5), dead), LivenessStatus::Live);
        assert_eq!(r.status(at(100, 0), dead), LivenessStatus::Suspect);
        assert_eq!(r.status(at(399, 0), dead), LivenessStatus::Suspect);
        assert_eq!(r.status(at(400, 0), dead), LivenessStatus::Dead);
        assert!(r.is_live(at(99, 0)) && !r.is_live(at(100, 0)));
    }

    /// TC-REP-019: a start writes `stored + 1`; a held epoch extends while stored, never moves
    /// the expiration back, and is refused once incremented.
    #[test]
    fn tc_rep_019_heartbeat_epoch_rules() {
        // The rules, not the constant (DEC-038 made it 3 s): a 9 s expiry.
        let expiry = Duration::from_secs(9);
        let now = Timestamp::new(1_000 * S, 0);
        let first = heartbeat_record(None, 4, None, now, expiry).unwrap();
        assert_eq!((first.node_id, first.epoch), (4, 1));
        assert_eq!(first.expiration, Timestamp::new(1_009 * S, 0));
        assert_eq!(first.membership, NodeMembership::Active);
        // Extension under the held epoch.
        let later = Timestamp::new(1_004 * S, 0);
        let ext = heartbeat_record(Some(&first), 4, Some(1), later, expiry).unwrap();
        assert_eq!(ext.epoch, 1);
        assert_eq!(ext.expiration, Timestamp::new(1_013 * S, 0));
        // A clock behind the stored expiration never shortens it.
        let back = heartbeat_record(Some(&ext), 4, Some(1), now, Duration::ZERO).unwrap();
        assert_eq!(back.expiration, ext.expiration);
        // A restart (no held epoch) starts the next incarnation, keeping the other fields but
        // the drain, which ends with the incarnation (PD-701).
        let drained = LivenessRecord {
            draining: true,
            membership: NodeMembership::Decommissioning,
            ..ext
        };
        let restarted = heartbeat_record(Some(&drained), 4, None, later, expiry).unwrap();
        assert_eq!(restarted.epoch, 2);
        assert!(!restarted.draining);
        assert_eq!(restarted.membership, NodeMembership::Decommissioning);
        // The old incarnation is refused, naming the stored epoch.
        let err = heartbeat_record(Some(&restarted), 4, Some(1), later, expiry).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.details().get("reason").map(String::as_str),
            Some("liveness_epoch_changed")
        );
        assert_eq!(err.details().get("epoch").map(String::as_str), Some("2"));
        // A held epoch without a record (never written, or wiped) is refused too.
        assert!(heartbeat_record(None, 4, Some(1), later, expiry).is_err());
    }

    /// TC-REP-019: an epoch is incremented only once expired and only from the epoch seen.
    #[test]
    fn tc_rep_019_increment_epoch_rules() {
        let r = LivenessRecord {
            expiration: Timestamp::new(100 * S, 0),
            ..record()
        };
        let live = increment_epoch_record(Some(&r), 3, 7, Timestamp::new(99 * S, 9)).unwrap_err();
        assert_eq!(
            live.details().get("reason").map(String::as_str),
            Some("node_live")
        );
        let next = increment_epoch_record(Some(&r), 3, 7, Timestamp::new(100 * S, 0)).unwrap();
        assert_eq!(next, LivenessRecord { epoch: 8, ..r });
        let stale = increment_epoch_record(Some(&next), 3, 7, Timestamp::new(200 * S, 0));
        assert_eq!(
            stale
                .unwrap_err()
                .details()
                .get("reason")
                .map(String::as_str),
            Some("liveness_epoch_changed")
        );
        let missing = increment_epoch_record(None, 3, 7, Timestamp::new(200 * S, 0));
        assert_eq!(missing.unwrap_err().code(), ErrorCode::NotFound);
    }

    /// A clock the test sets.
    struct Fixed(Mutex<std::time::SystemTime>);

    impl Clock for Fixed {
        fn monotonic(&self) -> Duration {
            Duration::ZERO
        }
        fn wall(&self) -> std::time::SystemTime {
            *self.0.lock().unwrap()
        }
        fn sleep(&self, _: Duration) -> rustegon_sim_api::BoxFuture<'static, ()> {
            Box::pin(async {})
        }
    }

    /// TC-REP-019: the view keeps the newest sighting, judges by its clock, and refuses work
    /// under an epoch it no longer holds.
    #[test]
    fn tc_rep_019_view_answers_the_allocator_api() {
        let clock = Arc::new(Fixed(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_000))));
        let view = NodeLiveness::new(
            1,
            LivenessOptions::default(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        assert!(!view.is_live(1) && view.status(1).is_none() && view.held_epoch().is_none());
        let now = view.now();
        let mine = heartbeat_record(None, 1, None, now, LIVENESS_EXPIRY).unwrap();
        view.heartbeat_committed(mine);
        let other = heartbeat_record(None, 2, None, now, LIVENESS_EXPIRY).unwrap();
        view.observe([other, LivenessRecord { epoch: 3, ..other }, other]);
        assert_eq!(
            view.epoch(2),
            Some(3),
            "an older sighting never hides a newer one"
        );
        assert!(view.is_live(1) && view.is_live(2));
        assert!(view.check_epoch(1).is_ok());
        assert!(view.check_epoch(2).is_err());
        *clock.0.lock().unwrap() += Duration::from_secs(10);
        assert_eq!(view.status(2), Some(LivenessStatus::Suspect));
        assert!(view.check_epoch(1).is_err(), "its own record expired");
        *clock.0.lock().unwrap() += Duration::from_secs(300);
        let list = view.list();
        assert_eq!(list.len(), 2);
        assert!(list.iter().all(|n| n.status == LivenessStatus::Dead));
        view.lose_epoch();
        assert_eq!(view.held_epoch(), None);
    }

    /// ADR-045 points 3 and 4: the holder's own bound, and another node's epoch lease as live,
    /// expired, ended (bounded by the incremented record's expiration, or after a restart by
    /// `seen + expiry + max_clock_offset`) or unknown; a lost epoch gives no bound at the
    /// holder although its record is still live (the negative control of the validity rule).
    #[test]
    fn fr_rep_004_epoch_lease_validity_and_take_over_bounds() {
        const D: Duration = Duration::from_millis(500);
        let clock = Arc::new(Fixed(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_000))));
        let view = NodeLiveness::new(
            1,
            LivenessOptions::default(),
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        let at = |secs: u64| Timestamp::new(secs * S, 0);
        let mine = heartbeat_record(None, 1, None, view.now(), LIVENESS_EXPIRY).unwrap();
        view.heartbeat_committed(mine);
        assert_eq!(view.own_lease_until(1), Some(at(1_003)));
        assert_eq!(view.own_lease_until(2), None, "not its epoch");
        view.lose_epoch();
        assert!(view.is_live(1), "the record is still live");
        assert_eq!(view.own_lease_until(1), None, "a lost epoch serves nothing");
        assert_eq!(view.epoch_lease(9, 1, D), EpochLeaseState::Unknown);

        // Node 2 at epoch 4, live until 1003.
        let two = LivenessRecord {
            node_id: 2,
            epoch: 4,
            expiration: at(1_003),
            draining: false,
            membership: NodeMembership::Active,
        };
        view.observe([two]);
        assert_eq!(view.epoch_lease(2, 4, D), EpochLeaseState::Live(at(1_003)));
        assert_eq!(view.epoch_lease(2, 5, D), EpochLeaseState::Unknown);
        *clock.0.lock().unwrap() += Duration::from_secs(3);
        assert_eq!(view.epoch_lease(2, 4, D), EpochLeaseState::Expired);
        // Incremented: the record keeps its expiration, which bounds the take-over.
        let bumped = increment_epoch_record(Some(&two), 2, 4, view.now()).unwrap();
        view.observe([bumped]);
        assert_eq!(view.epoch_lease(2, 4, D), EpochLeaseState::Ended(at(1_003)));
        // A restart seen at 1003 keeps its new record live far ahead: the bound is then
        // seen + expiry + offset.
        let restarted = LivenessRecord {
            epoch: 6,
            expiration: at(2_000),
            ..bumped
        };
        view.observe([restarted]);
        let bound = Timestamp::new(1_006 * S + 500_000_000, 0);
        assert_eq!(view.epoch_lease(2, 5, D), EpochLeaseState::Ended(bound));
        assert_eq!(view.epoch_lease(2, 4, D), EpochLeaseState::Ended(bound));
        // The time of the first sighting stays: a later look does not move the bound.
        *clock.0.lock().unwrap() += Duration::from_secs(60);
        view.observe([restarted]);
        assert_eq!(view.epoch_lease(2, 5, D), EpochLeaseState::Ended(bound));
        assert!(holds_liveness(&[], &[]));
        assert!(holds_liveness(&[], &[0x02, b'l', 0]));
        assert!(!holds_liveness(&[], &[0x02, b'l']));
        assert!(!holds_liveness(&[0x02, b'm'], &[]));
        assert!(!holds_liveness(&[0x03], &[]));
    }

    #[test]
    fn pd_701_drain_and_decommission_transitions() {
        use NodeMembership::{Active, Decommissioned, Decommissioning};
        let now = Timestamp::new(1_000, 0);
        let rec = heartbeat_record(None, 4, None, now, Duration::from_secs(9)).unwrap();
        let drained = drain_record(Some(&rec), 4).unwrap();
        assert!(drained.draining && drained.epoch == rec.epoch);
        assert_eq!(drain_record(Some(&drained), 4).unwrap(), drained);
        assert_eq!(
            drain_record(None, 4).unwrap_err().code(),
            ErrorCode::NotFound
        );
        // A heartbeat keeps the drain; a new incarnation ends it.
        let kept = heartbeat_record(
            Some(&drained),
            4,
            Some(rec.epoch),
            now,
            Duration::from_secs(9),
        )
        .unwrap();
        assert!(kept.draining);
        let restarted =
            heartbeat_record(Some(&drained), 4, None, now, Duration::from_secs(9)).unwrap();
        assert!(!restarted.draining);
        // Decommission: active -> decommissioning (draining) -> decommissioned, never back.
        let d = membership_record(Some(&rec), 4, Decommissioning).unwrap();
        assert!(d.draining && d.membership == Decommissioning);
        assert!(membership_record(Some(&rec), 4, Decommissioned).is_err());
        let gone = membership_record(Some(&d), 4, Decommissioned).unwrap();
        assert_eq!(gone.membership, Decommissioned);
        assert_eq!(
            membership_record(Some(&gone), 4, Decommissioned).unwrap(),
            gone
        );
        for to in [Active, Decommissioning] {
            let e = membership_record(Some(&gone), 4, to).unwrap_err();
            assert_eq!(
                e.details().get("reason").map(String::as_str),
                Some("decommissioned")
            );
        }
        assert!(drain_record(Some(&gone), 4).is_err());
        // A decommissioned node does not rejoin: a new incarnation gets no epoch; the running
        // one still heartbeats until it stops.
        let e = heartbeat_record(Some(&gone), 4, None, now, Duration::from_secs(9)).unwrap_err();
        assert_eq!(
            e.details().get("reason").map(String::as_str),
            Some("decommissioned")
        );
        assert!(
            heartbeat_record(
                Some(&gone),
                4,
                Some(gone.epoch),
                now,
                Duration::from_secs(9)
            )
            .is_ok()
        );
        // Undrain: active only, idempotent, epoch and expiration kept.
        let undrained = undrain_record(Some(&drained), 4).unwrap();
        assert_eq!(
            undrained,
            LivenessRecord {
                draining: false,
                ..drained
            }
        );
        assert_eq!(undrain_record(Some(&undrained), 4).unwrap(), undrained);
        assert_eq!(
            undrain_record(None, 4).unwrap_err().code(),
            ErrorCode::NotFound
        );
        for (r, reason) in [(&d, "invalid_transition"), (&gone, "decommissioned")] {
            let e = undrain_record(Some(r), 4).unwrap_err();
            assert_eq!(e.details().get("reason").map(String::as_str), Some(reason));
        }
        // A restart keeps the decommission and its drain decision is the membership's.
        let again = heartbeat_record(Some(&d), 4, None, now, Duration::from_secs(9)).unwrap();
        assert_eq!(again.membership, Decommissioning);
    }

    /// PD-732 (DEC-039): a delayed copy of the heartbeat a drain or decommission write was
    /// based on (equal epoch and expiration) never hides it, and `seen` keeps its first time.
    #[test]
    fn pd_732_equal_records_keep_the_drain() {
        use NodeMembership::Decommissioning;
        let t0 = Timestamp::new(1_000, 0);
        let t1 = Timestamp::new(2_000, 0);
        let rec = heartbeat_record(None, 4, None, t0, Duration::from_secs(9)).unwrap();
        let drained = drain_record(Some(&rec), 4).unwrap();
        let decom = membership_record(Some(&drained), 4, Decommissioning).unwrap();
        let mut view = View::default();
        merge(&mut view, rec, t0);
        merge(&mut view, drained, t1);
        merge(&mut view, rec, t1);
        assert_eq!(view.records[&4], drained);
        merge(&mut view, decom, t1);
        merge(&mut view, drained, t1);
        merge(&mut view, rec, t1);
        assert_eq!(view.records[&4], decom);
        assert_eq!(view.seen[&4], (rec.epoch, t0));
        // A later heartbeat still wins and keeps the flags; a new epoch still replaces.
        let hb =
            heartbeat_record(Some(&decom), 4, Some(rec.epoch), t1, Duration::from_secs(9)).unwrap();
        merge(&mut view, hb, t1);
        assert_eq!(view.records[&4], hb);
        assert!(hb.draining && hb.membership == Decommissioning);
    }
}
