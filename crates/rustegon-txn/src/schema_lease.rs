// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! Schema leases (ADR-046, PD-747; database-engine.md §2.2): a node-local cache of catalog
//! reads that lets data transactions act under a descriptor version without reading range 1.
//!
//! **What is cached.** Point reads (`get`) and prefix scans of keys under the configured
//! prefixes (the catalog's descriptor, name and index keys), absent values included, each with
//! `first_seen` (the snapshot that showed this value first) and a deadline cell
//! ([`CommitDeadline`]) at `validated + lease`.
//!
//! **Use** ([`Txn::leased_get`](crate::Txn::leased_get)): a transaction that wrote nothing
//! under the prefixes, with `first_seen ≤ read_ts < cell`, takes the cached value and the cell
//! as a commit deadline; any other transaction reads in the transaction (the serializable
//! read of before), and what it read fills the cache at its read timestamp.
//!
//! **Fills never go back in time.** A drain records a floor per retired key (the commit
//! timestamp of the change): a fill from a snapshot below it would bring the replaced value
//! back after the drain point, so it is ignored; so is a fill from a snapshot older than the
//! cached value's `first_seen`.
//!
//! **Drain** ([`SchemaLeaseCache::drain`], run by the commit of a transaction that wrote under
//! the prefixes): retire the keys here (remove the entries, raise their floors, lower their
//! cells to this node's HLC now), then on every other member through [`DrainPeers`], which
//! also waits out a member that does not answer. Why this gives the two-version invariant:
//! ADR-046 "Why it is safe".
//!
//! **Held, armed, fenced** (ADR-047): a cache is *armed* (used) unless its node runs liveness
//! and has not committed a heartbeat yet (*held*: no lookups, no fills), or it was *fenced*
//! ([`SchemaLeaseCache::fence`]: every cell lowered as by a drain, then never used again) by a
//! node about to write itself decommissioned, which other nodes' drains may then skip.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::Duration,
};

use bytes::Bytes;
use rustegon_mvcc::{Hlc, Timestamp};
use rustegon_sim_api::Clock;

use crate::txn::CommitDeadline;

/// The validity of a cached value after the snapshot that last showed it current (ADR-046
/// point 3, `L`): the longest a member that misses a drain can act under a replaced value.
pub const SCHEMA_LEASE: Duration = Duration::from_secs(10);

/// An entry is refreshed in the background once its validation is this old (`L/4`): range 1
/// may then be unavailable for `3L/4` before cached entries expire.
pub const SCHEMA_REFRESH_AGE: Duration = Duration::from_millis(2_500);

/// Entries not used for this long are dropped instead of refreshed.
pub const SCHEMA_IDLE: Duration = Duration::from_secs(60);

/// How a drain reaches the other members of the cluster (ADR-046 point 4).
pub trait DrainPeers: Send + Sync {
    /// Retires `keys`, written at `commit_ts`, on every other member, merges their answers
    /// into this node's HLC, and returns once each member answered or, for one that did not,
    /// this node's HLC passed `commit_ts + lease`.
    fn drain_peers(&self, keys: &[Vec<u8>], commit_ts: Timestamp, lease: Duration);
}

/// The request frame of a drain sent to another member (`SchemaDrain`, protocol.md §11): no
/// range (`range_id` 0), the sender's HLC, `deadline`.
#[must_use]
pub fn encode_drain(
    clock: Timestamp,
    deadline: Duration,
    commit_ts: Timestamp,
    keys: &[Vec<u8>],
) -> Vec<u8> {
    crate::wire::encode_request(
        0,
        clock,
        Some(deadline),
        &crate::eval::RangeRequest::SchemaDrain {
            commit_ts,
            keys: keys.to_vec(),
        },
    )
}

/// The member's answer to [`encode_drain`]: its clock and the timestamp it retired the keys at,
/// or why there is none (an error frame, another response, a malformed frame).
///
/// # Errors
/// The member's error, or `RGN-5002` for a frame that is not a drain answer.
pub fn decode_drained(bytes: &[u8]) -> Result<(Timestamp, Timestamp), rustegon_common::Error> {
    let (clock, outcome) = crate::wire::decode_response(bytes)?;
    match outcome? {
        crate::eval::RangeResponse::Drained(h) => Ok((clock, h)),
        _ => Err(rustegon_common::Error::new(
            rustegon_common::ErrorCode::StorageCorruption,
            "a schema drain answered with another response",
        )),
    }
}

/// A cached value (module docs).
#[derive(Debug)]
struct Entry<V> {
    value: V,
    first_seen: Timestamp,
    cell: Arc<CommitDeadline>,
    /// Monotonic time of the last use.
    used: Duration,
}

type Rows = Vec<(Vec<u8>, Bytes)>;

/// Whether the cache is used (module docs, "Held, armed, fenced").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Mode {
    #[default]
    Armed,
    Held,
    Fenced,
}

#[derive(Debug, Default)]
struct Inner {
    mode: Mode,
    gets: HashMap<Vec<u8>, Entry<Option<Bytes>>>,
    scans: HashMap<Vec<u8>, Entry<Rows>>,
    /// Retired key → the largest commit timestamp that retired it.
    floors: BTreeMap<Vec<u8>, Timestamp>,
}

impl Inner {
    /// The largest floor of a key under `prefix` (a scan's floor).
    fn floor_under(&self, prefix: &[u8]) -> Option<Timestamp> {
        self.floors
            .range(prefix.to_vec()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(_, ts)| *ts)
            .max()
    }
}

/// The keys to refresh: point keys and scan prefixes (see [`SchemaLeaseCache::due`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DueKeys {
    /// Point keys.
    pub gets: Vec<Vec<u8>>,
    /// Scan prefixes.
    pub scans: Vec<Vec<u8>>,
}

/// The node-local schema lease cache (module docs).
pub struct SchemaLeaseCache {
    prefixes: Vec<Vec<u8>>,
    lease: Duration,
    hlc: Arc<Hlc>,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
    peers: OnceLock<Arc<dyn DrainPeers>>,
}

impl std::fmt::Debug for SchemaLeaseCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchemaLeaseCache")
            .field("prefixes", &self.prefixes)
            .field("lease", &self.lease)
            .finish_non_exhaustive()
    }
}

fn plus(ts: Timestamp, d: Duration) -> Timestamp {
    let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    Timestamp::new(ts.wall.saturating_add(nanos), 0)
}

impl SchemaLeaseCache {
    /// A cache of the keys under `prefixes`, valid `lease` after their last validation.
    #[must_use]
    pub fn new(
        prefixes: Vec<Vec<u8>>,
        lease: Duration,
        hlc: Arc<Hlc>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            prefixes,
            lease,
            hlc,
            clock,
            inner: Mutex::new(Inner::default()),
            peers: OnceLock::new(),
        }
    }

    /// Installs how drains reach the other members; a second call is ignored. Without it a
    /// drain is local (a single node).
    pub fn set_peers(&self, peers: Arc<dyn DrainPeers>) {
        let _ = self.peers.set(peers);
    }

    /// The prefixes whose keys are cached and drained.
    #[must_use]
    pub fn prefixes(&self) -> &[Vec<u8>] {
        &self.prefixes
    }

    /// Whether `key` lies under the prefixes.
    #[must_use]
    pub fn covers(&self, key: &[u8]) -> bool {
        self.prefixes.iter().any(|p| key.starts_with(p))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cached value of `key` usable at `read_ts`, with its deadline cell.
    #[must_use]
    pub fn lookup_get(
        &self,
        key: &[u8],
        read_ts: Timestamp,
    ) -> Option<(Option<Bytes>, Arc<CommitDeadline>)> {
        let now = self.clock.monotonic();
        let mut inner = self.lock();
        if inner.mode != Mode::Armed {
            return None;
        }
        let e = inner.gets.get_mut(key)?;
        usable(e, read_ts, now).then(|| (e.value.clone(), Arc::clone(&e.cell)))
    }

    /// The cached rows of the scan of `prefix` usable at `read_ts`, with their deadline cell.
    #[must_use]
    pub fn lookup_scan(
        &self,
        prefix: &[u8],
        read_ts: Timestamp,
    ) -> Option<(Rows, Arc<CommitDeadline>)> {
        let now = self.clock.monotonic();
        let mut inner = self.lock();
        if inner.mode != Mode::Armed {
            return None;
        }
        let e = inner.scans.get_mut(prefix)?;
        usable(e, read_ts, now).then(|| (e.value.clone(), Arc::clone(&e.cell)))
    }

    /// Records that a snapshot at `ts` showed `value` for `key` (module docs).
    pub fn fill_get(&self, key: &[u8], value: Option<Bytes>, ts: Timestamp) {
        let now = self.clock.monotonic();
        let mut inner = self.lock();
        if inner.mode != Mode::Armed || inner.floors.get(key).is_some_and(|f| ts < *f) {
            return;
        }
        let lease = self.lease;
        fill(inner.gets.entry(key.to_vec()), value, ts, lease, now);
    }

    /// Records that a snapshot at `ts` showed `rows` for the scan of `prefix`.
    pub fn fill_scan(&self, prefix: &[u8], rows: Rows, ts: Timestamp) {
        let now = self.clock.monotonic();
        let mut inner = self.lock();
        if inner.mode != Mode::Armed || inner.floor_under(prefix).is_some_and(|f| ts < f) {
            return;
        }
        let lease = self.lease;
        fill(inner.scans.entry(prefix.to_vec()), rows, ts, lease, now);
    }

    /// Retires `keys`, written at `commit_ts`, from this node's cache; returns the HLC
    /// timestamp at or above which no local transaction acting under them can commit.
    pub fn retire(&self, keys: &[Vec<u8>], commit_ts: Timestamp) -> Timestamp {
        let mut inner = self.lock();
        // Every timestamp this node gave out so far: no local transaction acting under the
        // retired values commits at or above it (`last`, not `now`: no clock read of its own,
        // which deterministic clocks would see).
        let h = self.hlc.last();
        for key in keys {
            let floor = inner.floors.entry(key.clone()).or_insert(commit_ts);
            *floor = (*floor).max(commit_ts);
            if let Some(e) = inner.gets.remove(key) {
                e.cell.lower(h);
            }
            inner.scans.retain(|prefix, e| {
                let hit = key.starts_with(prefix);
                if hit {
                    e.cell.lower(h);
                }
                !hit
            });
        }
        h
    }

    /// Holds an armed cache until [`SchemaLeaseCache::arm`]: a node that runs liveness uses it
    /// only once it committed a heartbeat (ADR-047 point 2).
    pub fn hold(&self) {
        let mut inner = self.lock();
        if inner.mode == Mode::Armed {
            inner.mode = Mode::Held;
        }
    }

    /// Arms a held cache; a fenced one stays fenced.
    pub fn arm(&self) {
        let mut inner = self.lock();
        if inner.mode == Mode::Held {
            inner.mode = Mode::Armed;
        }
    }

    /// Fences the cache for good (ADR-047 point 1): every entry retired and its cell lowered
    /// to this node's HLC, as a drain's local step does, and no lookup or fill afterwards.
    /// Returns the timestamp at or above which no local transaction acting under a cached
    /// value can commit; the caller writes its decommissioned record after this returns.
    pub fn fence(&self) -> Timestamp {
        let mut inner = self.lock();
        inner.mode = Mode::Fenced;
        let h = self.hlc.last();
        for e in inner.gets.values() {
            e.cell.lower(h);
        }
        for e in inner.scans.values() {
            e.cell.lower(h);
        }
        inner.gets.clear();
        inner.scans.clear();
        h
    }

    /// Whether the cache was fenced.
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.lock().mode == Mode::Fenced
    }

    /// The drain of ADR-046 point 4 (module docs).
    pub fn drain(&self, keys: &[Vec<u8>], commit_ts: Timestamp) {
        self.retire(keys, commit_ts);
        if let Some(peers) = self.peers.get() {
            peers.drain_peers(keys, commit_ts, self.lease);
        }
    }

    /// The entries to re-read now (validated at least [`SCHEMA_REFRESH_AGE`] ago and used in
    /// the last [`SCHEMA_IDLE`]); entries idle for longer are dropped.
    #[must_use]
    pub fn due(&self) -> DueKeys {
        let now = self.clock.monotonic();
        // An entry's validation is its cell minus the lease.
        let limit = plus(self.hlc.last(), self.lease);
        let stale = |cell: &CommitDeadline| plus(cell.get(), SCHEMA_REFRESH_AGE) <= limit;
        let mut inner = self.lock();
        inner
            .gets
            .retain(|_, e| now.saturating_sub(e.used) < SCHEMA_IDLE);
        inner
            .scans
            .retain(|_, e| now.saturating_sub(e.used) < SCHEMA_IDLE);
        DueKeys {
            gets: inner
                .gets
                .iter()
                .filter(|(_, e)| stale(&e.cell))
                .map(|(k, _)| k.clone())
                .collect(),
            scans: inner
                .scans
                .iter()
                .filter(|(_, e)| stale(&e.cell))
                .map(|(k, _)| k.clone())
                .collect(),
        }
    }

    /// Number of cached point reads and scans (tests, metrics).
    #[must_use]
    pub fn len(&self) -> (usize, usize) {
        let inner = self.lock();
        (inner.gets.len(), inner.scans.len())
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == (0, 0)
    }
}

fn usable<V>(e: &mut Entry<V>, read_ts: Timestamp, now: Duration) -> bool {
    e.used = now;
    e.first_seen <= read_ts && read_ts < e.cell.get()
}

fn fill<V: PartialEq>(
    slot: std::collections::hash_map::Entry<'_, Vec<u8>, Entry<V>>,
    value: V,
    ts: Timestamp,
    lease: Duration,
    now: Duration,
) {
    use std::collections::hash_map::Entry as Slot;
    match slot {
        Slot::Occupied(mut o) => {
            let e = o.get_mut();
            e.used = now;
            if e.value == value {
                // Still current at `ts`: valid for another lease from there.
                e.cell.raise(plus(ts, lease));
            } else if ts > e.first_seen {
                // A newer value whose drain has not arrived: the old cell keeps its own
                // deadline (transactions holding it stay bounded by it).
                *e = Entry {
                    value,
                    first_seen: ts,
                    cell: Arc::new(CommitDeadline::new(plus(ts, lease))),
                    used: now,
                };
            }
        }
        Slot::Vacant(v) => {
            v.insert(Entry {
                value,
                first_seen: ts,
                cell: Arc::new(CommitDeadline::new(plus(ts, lease))),
                used: now,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use rustegon_sim_api::SystemClock;

    use super::*;

    fn cache() -> SchemaLeaseCache {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        SchemaLeaseCache::new(
            vec![b"s".to_vec()],
            Duration::from_secs(10),
            Arc::new(Hlc::new(Arc::clone(&clock))),
            clock,
        )
    }

    fn ts(secs: u64) -> Timestamp {
        Timestamp::new(secs * 1_000_000_000, 0)
    }

    #[allow(clippy::unnecessary_wraps)] // Matches the cached `Option<Bytes>` values.
    fn v(s: &str) -> Option<Bytes> {
        Some(Bytes::copy_from_slice(s.as_bytes()))
    }

    #[test]
    fn pd_747_lookup_needs_first_seen_at_or_below_and_deadline_above_the_read_ts() {
        let c = cache();
        c.fill_get(b"sk", v("a"), ts(100));
        assert!(c.lookup_get(b"sk", ts(99)).is_none(), "older snapshot");
        let (value, cell) = c.lookup_get(b"sk", ts(100)).unwrap();
        assert_eq!(value, v("a"));
        assert_eq!(cell.get(), ts(110));
        assert!(c.lookup_get(b"sk", ts(110)).is_none(), "expired");
        c.fill_get(b"sk", v("a"), ts(105));
        assert_eq!(
            cell.get(),
            ts(115),
            "a later snapshot extends the same cell"
        );
    }

    #[test]
    fn pd_747_absent_values_are_cached_too() {
        let c = cache();
        c.fill_get(b"sk", None, ts(100));
        assert_eq!(c.lookup_get(b"sk", ts(101)).unwrap().0, None);
    }

    #[test]
    fn pd_747_retire_lowers_the_cell_and_blocks_fills_from_older_snapshots() {
        let c = cache();
        let now = c.hlc.now();
        c.fill_get(b"sk", v("a"), now);
        c.fill_scan(b"s", vec![(b"sk".to_vec(), Bytes::from_static(b"a"))], now);
        let (_, cell) = c.lookup_get(b"sk", now).unwrap();
        let (_, scan_cell) = c.lookup_scan(b"s", now).unwrap();
        let commit = c.hlc.now();
        let h = c.retire(&[b"sk".to_vec()], commit);
        assert!(h >= commit);
        assert_eq!(cell.get(), h);
        assert_eq!(scan_cell.get(), h, "a scan over the key is retired too");
        assert!(c.is_empty());
        // A fallback transaction whose snapshot predates the change refills nothing.
        c.fill_get(b"sk", v("a"), now);
        c.fill_scan(b"s", vec![], now);
        assert!(c.is_empty());
        // A snapshot at or above the change does.
        c.fill_get(b"sk", v("b"), commit);
        assert_eq!(c.lookup_get(b"sk", commit).unwrap().0, v("b"));
    }

    #[test]
    fn pd_747_a_newer_value_replaces_an_older_one_never_the_reverse() {
        let c = cache();
        c.fill_get(b"sk", v("new"), ts(200));
        c.fill_get(b"sk", v("old"), ts(150));
        assert_eq!(c.lookup_get(b"sk", ts(200)).unwrap().0, v("new"));
        let (_, old_cell) = c.lookup_get(b"sk", ts(200)).unwrap();
        c.fill_get(b"sk", v("newer"), ts(205));
        assert_eq!(c.lookup_get(b"sk", ts(205)).unwrap().0, v("newer"));
        assert_eq!(
            old_cell.get(),
            ts(210),
            "the replaced cell keeps its deadline"
        );
    }

    #[test]
    fn adr_047_held_until_armed_and_fenced_for_good() {
        let c = cache();
        c.hold();
        c.fill_get(b"k", v("a"), ts(1));
        assert!(
            c.lookup_get(b"k", ts(2)).is_none(),
            "held: no fill, no lookup"
        );
        c.arm();
        c.fill_get(b"k", v("a"), ts(1));
        let (_, cell) = c.lookup_get(b"k", ts(2)).unwrap();
        assert!(cell.get() > ts(5), "armed: the lease");
        let h = c.fence();
        assert!(
            cell.get() <= h,
            "fenced: the cell held by a transaction is lowered"
        );
        assert!(c.is_fenced() && c.is_empty());
        c.arm();
        c.fill_get(b"k", v("a"), ts(20));
        assert!(c.lookup_get(b"k", ts(21)).is_none(), "fencing is final");
    }
}
