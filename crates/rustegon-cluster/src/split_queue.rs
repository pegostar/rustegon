// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The split and merge queue's decisions (distributed-architecture.md §4 table; FR-SHD-001,
//! AC-SHD-002; PD-570…PD-574): what the leaseholder of a range decides from its size and the
//! load it serves. The caller (`rustegon-engine`, one pass per interval on every node) knows the
//! collections (which keys are valid split points) and performs the splits and merges
//! (`RaftStore::split_range` / `merge_ranges`); everything here is a pure function of its
//! inputs or a per-node record of past observations, so each rule has a unit test.
//!
//! - **Size split**: the range's approximate size ([`approximate_size`]: the SST files that
//!   overlap it, half of a file that only partly does; memtables are not counted) is above
//!   `max_range_bytes`; the split key is the logical key at half of the range's bytes, found by
//!   a scan ([`size_median_key`]) only when the split is due, mapped to a valid split key.
//! - **Load split**: the QPS the range served here stayed above `split_qps` — or its busy time
//!   (`rustegon_txn::load`, the CPU proxy) above `split_cpu_percent` of one core, when that
//!   rule is on (PD-711) — for `split_qps_duration`; the split key is the median of the sampled request keys
//!   (`rustegon_txn::load`), which is the load-weighted median ([`load_split_key`]), mapped to a
//!   valid split key, and refused when every sample falls on one side of it (a single hot
//!   document: splitting cannot spread it).
//! - **Merge**: two adjacent ranges each below `merge_max_bytes` and each below half of
//!   `merge_qps` (and, with the CPU rule on, below half of `split_cpu_percent`, so a merged
//!   range is not CPU-hot at once) for `merge_duration` (so the pair is below `merge_qps`, the table's combined
//!   rule, at every observation; per-range tracking keeps the record per range), with their
//!   current combined QPS below `merge_qps` too and their combined size below
//!   `max_range_bytes`, so the size rule does not split them again at once ([`merge_due`]).
//!   A merge needs both leases on one node (PD-574 (a), PD-590): the leaseholder of the right
//!   range, once that range is small and cold for `merge_duration` and its left neighbour is
//!   small ([`colocation_due`]), moves its lease to the left range's holder; there the right
//!   range counts as cold for the duration if it was cold at every observation since its lease
//!   arrived (its previous holder checked the duration before handing it over), and that node
//!   merges. A node that moved a right range's lease for a merge waits
//!   [`COLOCATION_BACKOFF`] `× merge_duration` before it moves that range's lease for a merge
//!   again ([`Tracker::may_colocate`], PD-773): a left range too busy to merge is not chased
//!   from node to node.
//!
//! QPS is the difference of a range's request counter between two passes over the time between
//! them ([`Tracker::observe`]); a range observed for the first time has no rate yet and is
//! neither hot nor cold. The tracker is per node: a range whose lease moves here starts a new
//! record, so a decision always rests on load this node saw itself.

use std::{collections::BTreeMap, time::Duration};

use rustegon_mvcc::{RangeAppliedState, ReplicaError, key::MvccKey};
use rustegon_sim_api::Clock;
use rustegon_storage::{LsmEngine, version::NUM_LEVELS};

use crate::raft_replica::{RaftStore, Ticket, Waiter};

/// Default `range.max_bytes`: 512 MiB (distributed-architecture.md §4).
pub const DEFAULT_MAX_RANGE_BYTES: u64 = 512 << 20;
/// Default `range.split_qps` (§4).
pub const DEFAULT_SPLIT_QPS: u64 = 2_500;
/// Default `range.split_qps_secs` (§4: sustained 10 s).
pub const DEFAULT_SPLIT_QPS_DURATION: Duration = Duration::from_secs(10);
/// Default `range.merge_max_bytes`: 32 MiB (§4).
pub const DEFAULT_MERGE_MAX_BYTES: u64 = 32 << 20;
/// Default `range.merge_qps`: combined QPS of the pair (§4).
pub const DEFAULT_MERGE_QPS: u64 = 1_250;
/// How many `merge_duration`s a node waits before it moves the same right range's lease for a
/// merge again (module docs, PD-773).
pub const COLOCATION_BACKOFF: u32 = 10;
/// Default `range.merge_after_secs`: 10 min (§4).
pub const DEFAULT_MERGE_DURATION: Duration = Duration::from_secs(600);
/// Default `range.split_cpu_percent`: 0, the CPU rule off until its accounting is validated
/// (PD-711; the §4 table's value is 50).
pub const DEFAULT_SPLIT_CPU_PERCENT: u64 = 0;

/// The queue's thresholds (module docs; `[range]` settings of `rustegond`).
#[derive(Debug, Clone, PartialEq)]
pub struct QueueOptions {
    /// Size above which a range splits.
    pub max_range_bytes: u64,
    /// QPS above which a range is hot.
    pub split_qps: u64,
    /// How long a range must stay hot before it splits.
    pub split_qps_duration: Duration,
    /// Busy time, in percent of one core, above which a range is hot too (PD-711); 0 = off.
    pub split_cpu_percent: u64,
    /// Size below which a range may merge.
    pub merge_max_bytes: u64,
    /// Combined QPS below which two ranges may merge.
    pub merge_qps: u64,
    /// How long both ranges must stay cold before they merge.
    pub merge_duration: Duration,
    /// Whether merges run at all.
    pub merge_enabled: bool,
    /// Whether the size and load rules start splits; manual split points split either way.
    pub auto_split: bool,
}

impl Default for QueueOptions {
    fn default() -> Self {
        Self {
            max_range_bytes: DEFAULT_MAX_RANGE_BYTES,
            split_qps: DEFAULT_SPLIT_QPS,
            split_qps_duration: DEFAULT_SPLIT_QPS_DURATION,
            split_cpu_percent: DEFAULT_SPLIT_CPU_PERCENT,
            merge_max_bytes: DEFAULT_MERGE_MAX_BYTES,
            merge_qps: DEFAULT_MERGE_QPS,
            merge_duration: DEFAULT_MERGE_DURATION,
            merge_enabled: true,
            auto_split: true,
        }
    }
}

/// What a range looked like at a pass.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Observed {
    /// QPS since the previous pass (`None` at the first observation).
    pub qps: Option<f64>,
    /// Busy time since the previous pass, in cores (1.0 = one core busy all the time; `None`
    /// at the first observation or without busy time measured).
    pub cpu: Option<f64>,
    /// How long the range has been hot (above `split_qps`) without interruption.
    pub hot_for: Duration,
    /// How long the range has been cold (below half of `merge_qps`) without interruption.
    pub cold_for: Duration,
    /// Whether the range was cold at every observation since this node's record of it began
    /// (its lease came here then, or it was split): the right range of a merge whose lease its
    /// previous holder moved here (module docs, PD-590).
    pub cold_throughout: bool,
}

#[derive(Debug, Clone, Copy)]
struct Record {
    /// When this node's record of the range began.
    since: Duration,
    requests: u64,
    /// The busy time counter (`None`: not measured).
    busy: Option<Duration>,
    at: Duration,
    hot_since: Option<Duration>,
    cold_since: Option<Duration>,
}

/// Per-node record of the ranges' load across passes (module docs).
#[derive(Debug, Default)]
pub struct Tracker {
    ranges: BTreeMap<u64, Record>,
    /// The store's layout version, the ranges served and the time of the last meta1
    /// re-assertion that wrote or found everything (`crate::meta1`, PD-621).
    meta1_checked: Option<(u64, Vec<u64>, Duration)>,
    /// When this node last moved each right range's lease away for a merge (PD-773). Kept
    /// apart from `ranges`: that record ends when the lease leaves, this one must outlive it.
    colocated: BTreeMap<u64, Duration>,
}

/// Longest time between two meta1 re-assertions of a node whose layout did not change
/// (`crate::meta1`, PD-621): a lost update is repaired within it plus one queue pass.
pub const META1_REASSERT_INTERVAL: Duration = Duration::from_secs(10);

impl Tracker {
    /// Whether a meta1 re-assertion is due (PD-621): the layout or the ranges this node
    /// serves (`served`, range ids) changed since the last one that succeeded (a split, a
    /// merge, a snapshot, a restart, a lease that came here), or [`META1_REASSERT_INTERVAL`]
    /// passed (an update lost elsewhere).
    #[must_use]
    pub fn meta1_due(&self, layout_version: u64, served: &[u64], now: Duration) -> bool {
        self.meta1_checked
            .as_ref()
            .is_none_or(|(version, ids, at)| {
                *version != layout_version
                    || ids.as_slice() != served
                    || now.saturating_sub(*at) >= META1_REASSERT_INTERVAL
            })
    }

    /// Records a re-assertion that succeeded at `now` over `layout_version` and `served`.
    pub fn meta1_done(&mut self, layout_version: u64, served: Vec<u64>, now: Duration) {
        self.meta1_checked = Some((layout_version, served, now));
    }

    /// Records that range `range_id` had served `requests` requests in all (its monotonic
    /// counter) at `now` (monotonic), and returns what that says about it.
    pub fn observe(
        &mut self,
        range_id: u64,
        requests: u64,
        now: Duration,
        options: &QueueOptions,
    ) -> Observed {
        self.observe_load(range_id, requests, None, now, options)
    }

    /// [`Tracker::observe`] with the range's busy time counter too (`rustegon_txn::load`;
    /// `None` when not measured), for the CPU rule (PD-711).
    pub fn observe_load(
        &mut self,
        range_id: u64,
        requests: u64,
        busy: Option<Duration>,
        now: Duration,
        options: &QueueOptions,
    ) -> Observed {
        let Some(previous) = self.ranges.get(&range_id).copied() else {
            self.ranges.insert(
                range_id,
                Record {
                    since: now,
                    requests,
                    busy,
                    at: now,
                    hot_since: None,
                    cold_since: None,
                },
            );
            return Observed::default();
        };
        let elapsed = now.saturating_sub(previous.at).as_secs_f64();
        if elapsed <= 0.0 {
            return self.current(range_id, now);
        }
        // A counter that went backwards belongs to a new evaluator (the range was recreated
        // here): count from zero.
        let delta = requests.checked_sub(previous.requests).unwrap_or(requests);
        #[allow(clippy::cast_precision_loss)]
        let qps = delta as f64 / elapsed;
        // The same for the busy time, as a share of one core (PD-711).
        let cpu = busy.map(|b| {
            let spent = previous.busy.and_then(|p| b.checked_sub(p)).unwrap_or(b);
            spent.as_secs_f64() / elapsed
        });
        #[allow(clippy::cast_precision_loss)]
        let cpu_limit =
            (options.split_cpu_percent > 0).then(|| options.split_cpu_percent as f64 / 100.0);
        let cpu_hot = matches!((cpu, cpu_limit), (Some(c), Some(l)) if c > l);
        // Cold for a merge only below half the CPU limit too, so the pair stays below it.
        let cpu_cold = match (cpu, cpu_limit) {
            (Some(c), Some(l)) => c < l / 2.0,
            _ => true,
        };
        #[allow(clippy::cast_precision_loss)]
        let hot = qps > options.split_qps as f64 || cpu_hot;
        #[allow(clippy::cast_precision_loss)]
        let cold = qps < options.merge_qps as f64 / 2.0 && cpu_cold;
        let record = Record {
            since: previous.since,
            requests,
            busy,
            at: now,
            hot_since: if hot {
                previous.hot_since.or(Some(previous.at))
            } else {
                None
            },
            cold_since: if cold {
                previous.cold_since.or(Some(previous.at))
            } else {
                None
            },
        };
        self.ranges.insert(range_id, record);
        Observed {
            qps: Some(qps),
            cpu,
            ..self.current(range_id, now)
        }
    }

    fn current(&self, range_id: u64, now: Duration) -> Observed {
        let Some(r) = self.ranges.get(&range_id) else {
            return Observed::default();
        };
        Observed {
            qps: None,
            cpu: None,
            hot_for: r
                .hot_since
                .map_or(Duration::ZERO, |s| now.saturating_sub(s)),
            cold_for: r
                .cold_since
                .map_or(Duration::ZERO, |s| now.saturating_sub(s)),
            cold_throughout: r.cold_since == Some(r.since),
        }
    }

    /// Whether this node may move the lease of the right range `right` to its left neighbour's
    /// holder for a merge at `now`: not within [`COLOCATION_BACKOFF`] `× merge_duration` of the
    /// last time it did (module docs, PD-773).
    #[must_use]
    pub fn may_colocate(&self, right: u64, now: Duration, options: &QueueOptions) -> bool {
        self.colocated
            .get(&right)
            .is_none_or(|&at| now.saturating_sub(at) >= options.merge_duration * COLOCATION_BACKOFF)
    }

    /// Records that this node moved the lease of `right` for a merge at `now`; pauses that
    /// ended are forgotten (the map stays as small as the moves of one pause).
    pub fn note_colocated(&mut self, right: u64, now: Duration, options: &QueueOptions) {
        let pause = options.merge_duration * COLOCATION_BACKOFF;
        self.colocated
            .retain(|_, at| now.saturating_sub(*at) < pause);
        self.colocated.insert(right, now);
    }

    /// Forgets every range not in `live` (merged away, or no longer served here) and the
    /// history of `reset` (just split: its load is now spread over two ranges).
    pub fn retain(&mut self, live: &[u64], reset: &[u64]) {
        self.ranges
            .retain(|id, _| live.contains(id) && !reset.contains(id));
    }
}

/// Why a range splits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitTrigger {
    /// Above `max_range_bytes`.
    Size,
    /// Hot for `split_qps_duration`.
    Load,
    /// A split point an operator asked for (`ALTER COLLECTION … SPLIT AT`, presplit).
    Manual,
}

impl SplitTrigger {
    /// The metric label (`rustegon_range_splits_total{trigger}`).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Load => "load",
            Self::Manual => "manual",
        }
    }
}

/// Whether a range of `size` bytes that looks like `observed` is due for a split, and why.
/// Size first: a large range splits whatever its load.
#[must_use]
pub fn split_due(size: u64, observed: &Observed, options: &QueueOptions) -> Option<SplitTrigger> {
    if !options.auto_split {
        return None;
    }
    if size > options.max_range_bytes {
        return Some(SplitTrigger::Size);
    }
    (observed.qps.is_some() && observed.hot_for >= options.split_qps_duration)
        .then_some(SplitTrigger::Load)
}

/// Whether two adjacent ranges whose leases this node holds may merge (module docs): both
/// small, the left one cold for `merge_duration`, the right one too or cold since its lease
/// came here, their current combined QPS below `merge_qps` and their combined size below
/// `max_range_bytes`.
#[must_use]
pub fn merge_due(left: (u64, &Observed), right: (u64, &Observed), options: &QueueOptions) -> bool {
    let small = |size: u64| size < options.merge_max_bytes;
    let cold = |o: &Observed| o.qps.is_some() && o.cold_for >= options.merge_duration;
    let right_cold = cold(right.1) || (right.1.qps.is_some() && right.1.cold_throughout);
    #[allow(clippy::cast_precision_loss)]
    let combined =
        left.1.qps.unwrap_or(0.0) + right.1.qps.unwrap_or(0.0) < options.merge_qps as f64;
    // The CPU rule's counterpart (PD-711): the merged range must not be CPU-hot at once.
    #[allow(clippy::cast_precision_loss)]
    let combined_cpu = options.split_cpu_percent == 0
        || left.1.cpu.unwrap_or(0.0) + right.1.cpu.unwrap_or(0.0)
            < options.split_cpu_percent as f64 / 100.0;
    options.merge_enabled
        && combined_cpu
        && small(left.0)
        && small(right.0)
        && left.0.saturating_add(right.0) < options.max_range_bytes
        && cold(left.1)
        && right_cold
        && combined
}

/// Whether the holder of a right range (`right`), which does not hold its left neighbour's
/// lease, should move its lease to that neighbour's holder for a merge (module docs): both
/// small (`left_size` from this node's replica of the left range) and the right range cold for
/// `merge_duration`. The left range's load is the other node's to judge ([`merge_due`]).
#[must_use]
pub fn colocation_due(left_size: u64, right: (u64, &Observed), options: &QueueOptions) -> bool {
    options.merge_enabled
        && left_size < options.merge_max_bytes
        && right.0 < options.merge_max_bytes
        && left_size.saturating_add(right.0) < options.max_range_bytes
        && right.1.qps.is_some()
        && right.1.cold_for >= options.merge_duration
}

/// Whether `key` is strictly inside the range `[start, end)` (`end` empty: the end of the key
/// space): a split there leaves both halves non-empty.
#[must_use]
pub fn strictly_inside(key: &[u8], start: &[u8], end: &[u8]) -> bool {
    key > start && (end.is_empty() || key < end)
}

/// The load split key of a range `[start, end)` from its sampled request keys (module docs):
/// `candidate` maps a sampled key to the valid split key at or below it (`None`: no valid
/// split point near it); the result is the median candidate, provided it is strictly inside the
/// range and sampled keys fall on both sides of it.
#[must_use]
pub fn load_split_key(
    samples: &[Vec<u8>],
    start: &[u8],
    end: &[u8],
    candidate: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    // The median over the samples that give a split point inside the range: requests on keys
    // no split can separate (the system keyspace of range 1, a key at the range start) weigh
    // nothing in where the user load is cut.
    let mut candidates: Vec<Vec<u8>> = samples
        .iter()
        .filter_map(|s| candidate(s))
        .filter(|k| strictly_inside(k, start, end))
        .collect();
    candidates.sort();
    let key = candidates.get(candidates.len() / 2)?.clone();
    let left = samples
        .iter()
        .filter(|s| s.as_slice() < key.as_slice())
        .count();
    (left > 0 && left < samples.len()).then_some(key)
}

/// The approximate size of the logical keys `[start, end)` in `engine` (module docs): the
/// bytes of the SST files wholly inside, plus half of those that only overlap it.
#[must_use]
pub fn approximate_size(engine: &LsmEngine, start: &[u8], end: &[u8]) -> u64 {
    let version = engine.current_version();
    let mut bytes = 0u64;
    for level in 0..NUM_LEVELS {
        for file in version.files(level) {
            let lo = logical(file.smallest.user_key());
            let hi = logical(file.largest.user_key());
            let below_end = end.is_empty() || lo < end;
            if !(below_end && hi >= start) {
                continue;
            }
            let inside = lo >= start && (end.is_empty() || hi < end);
            bytes += if inside { file.size } else { file.size / 2 };
        }
    }
    bytes
}

/// The logical key of an engine key (the key itself if it carries no MVCC suffix).
fn logical(engine_key: &[u8]) -> &[u8] {
    MvccKey::decode(engine_key).map_or(engine_key, |k| k.logical())
}

/// Marks [`size_median_key`] keeps at least (one per 1/64 of the bytes, at most twice as many).
const MARKS: u64 = 64;

/// The logical key at half of the bytes (keys and values) of `[start, end)` in `engine`, found
/// by one scan (module docs: run only when a size split is due); `None` for an empty range.
///
/// # Errors
/// Storage errors.
pub fn size_median_key(
    engine: &LsmEngine,
    start: &[u8],
    end: &[u8],
) -> Result<Option<Vec<u8>>, ReplicaError> {
    let storage = |e| ReplicaError::from(rustegon_mvcc::MvccError::from(e));
    // Keys at every 1/64 of the bytes scanned, then the one closest to half the total: one
    // pass, a bounded memory.
    let mut it = engine.iterator(None).map_err(storage)?;
    it.seek(start).map_err(storage)?;
    let mut total = 0u64;
    let mut marks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut step = 1u64;
    while it.valid() {
        let key = logical(it.key());
        if !end.is_empty() && key >= end {
            break;
        }
        total += (it.key().len() + it.value().len()) as u64;
        if marks.last().is_none_or(|(at, _)| total >= at + step) {
            marks.push((total, key.to_vec()));
            if marks.len() as u64 > 2 * MARKS {
                // Too many marks: keep every other one, double the step.
                marks = marks.into_iter().step_by(2).collect();
                step *= 2;
            }
        }
        it.next().map_err(storage)?;
    }
    let half = total / 2;
    Ok(marks
        .into_iter()
        .min_by_key(|(at, _)| at.abs_diff(half))
        .map(|(_, key)| key))
}

/// A [`Waiter`] for a thread that may block (the split queue of `rustegond`): proposals wait
/// until `deadline` (monotonic, on `clock`), and a pause waits for the store's progress for a
/// moment.
pub struct BlockingWaiter<'a> {
    /// The store waited on.
    pub store: &'a RaftStore,
    /// The store's clock.
    pub clock: &'a dyn Clock,
    /// When to give up (monotonic).
    pub deadline: Duration,
}

fn store_pause(store: &RaftStore, slice: Duration) {
    store.wait_progress(slice);
}

/// How long a pause of [`BlockingWaiter`] waits for progress at most.
const PAUSE: Duration = Duration::from_millis(20);

impl Waiter for BlockingWaiter<'_> {
    fn wait(&self, store: &RaftStore, ticket: &Ticket) -> Result<RangeAppliedState, ReplicaError> {
        store.wait_until(ticket, self.clock, self.deadline)
    }

    fn pause(&self) -> bool {
        if self.clock.monotonic() >= self.deadline {
            return false;
        }
        // The ticker and the transport run the store on other threads: wait for their next
        // round of passes (bounded).
        store_pause(self.store, PAUSE);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> QueueOptions {
        QueueOptions {
            split_qps: 100,
            split_qps_duration: Duration::from_secs(10),
            merge_qps: 100,
            merge_duration: Duration::from_secs(60),
            ..QueueOptions::default()
        }
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn tc_shd_001_load_split_is_due_only_after_the_qps_stayed_high_for_the_duration() {
        let o = options();
        let mut t = Tracker::default();
        assert_eq!(t.observe(7, 0, secs(0), &o), Observed::default());
        let mut requests = 0;
        for s in 1..=10 {
            requests += 200;
            let seen = t.observe(7, requests, secs(s), &o);
            let due = split_due(0, &seen, &o);
            // Hot since the first interval's start (0 s): due at 10 s, not before.
            assert_eq!(due.is_some(), s >= 10, "at {s} s: {seen:?}");
        }
        // One quiet interval resets the record.
        let seen = t.observe(7, requests + 10, secs(11), &o);
        assert_eq!(seen.hot_for, Duration::ZERO);
        assert_eq!(split_due(0, &seen, &o), None);
    }

    /// PD-711: with `split_cpu_percent` set, a range whose busy time stays above it for the
    /// duration is due for a load split however few requests it serves; at 0 (the default)
    /// or without busy time the rule is off. A range busy above half the limit is not cold,
    /// and a pair busy above the limit together does not merge.
    #[test]
    fn pd_711_cpu_rule_splits_a_busy_range_and_keeps_it_from_merging() {
        let o = QueueOptions {
            split_cpu_percent: 50,
            ..options()
        };
        let mut t = Tracker::default();
        let mut busy = Duration::ZERO;
        t.observe_load(7, 0, Some(busy), secs(0), &o);
        for s in 1..=10 {
            // 600 ms busy per second: 60 % of a core, 1 request per second.
            busy += Duration::from_millis(600);
            let seen = t.observe_load(7, s, Some(busy), secs(s), &o);
            assert!(seen.cpu.is_some_and(|c| (c - 0.6).abs() < 1e-9), "{seen:?}");
            assert_eq!(split_due(0, &seen, &o).is_some(), s >= 10, "at {s} s");
        }
        // Off: the same load is not hot without the rule or without busy time.
        let off = options();
        let mut t = Tracker::default();
        let mut busy = Duration::ZERO;
        t.observe_load(7, 0, Some(busy), secs(0), &off);
        let mut u = Tracker::default();
        u.observe_load(7, 0, None, secs(0), &o);
        for s in 1..=20 {
            busy += Duration::from_millis(600);
            let seen = t.observe_load(7, s, Some(busy), secs(s), &off);
            assert_eq!(split_due(0, &seen, &off), None);
            let seen = u.observe_load(7, s, None, secs(s), &o);
            assert_eq!(seen.cpu, None);
            assert_eq!(split_due(0, &seen, &o), None);
        }
        // Cold needs the busy time below half the limit (25 %) too.
        let merge = QueueOptions {
            merge_duration: secs(5),
            ..o.clone()
        };
        let mut t = Tracker::default();
        let mut busy = Duration::ZERO;
        t.observe_load(8, 0, Some(busy), secs(0), &merge);
        let mut seen = Observed::default();
        for s in 1..=10 {
            busy += Duration::from_millis(300);
            seen = t.observe_load(8, s, Some(busy), secs(s), &merge);
        }
        assert_eq!(seen.cold_for, Duration::ZERO, "{seen:?}");
        let cool = |cpu: f64| Observed {
            qps: Some(1.0),
            cpu: Some(cpu),
            cold_for: secs(60),
            ..Observed::default()
        };
        assert!(merge_due((10, &cool(0.2)), (10, &cool(0.2)), &merge));
        assert!(!merge_due((10, &cool(0.2)), (10, &cool(0.3)), &merge));
        assert!(merge_due((10, &cool(0.3)), (10, &cool(0.3)), &options()));
    }

    #[test]
    fn pd_578_auto_split_off_starts_no_size_or_load_split() {
        let o = QueueOptions {
            auto_split: false,
            ..QueueOptions::default()
        };
        let hot = Observed {
            qps: Some(1e9),
            hot_for: Duration::from_secs(3600),
            ..Observed::default()
        };
        assert_eq!(split_due(u64::MAX, &hot, &o), None);
        assert_eq!(
            split_due(u64::MAX, &hot, &QueueOptions::default()),
            Some(SplitTrigger::Size)
        );
    }

    #[test]
    fn tc_shd_001_size_split_wins_over_load() {
        let o = QueueOptions {
            max_range_bytes: 1000,
            ..options()
        };
        assert_eq!(
            split_due(1001, &Observed::default(), &o),
            Some(SplitTrigger::Size)
        );
        assert_eq!(split_due(1000, &Observed::default(), &o), None);
    }

    /// PD-773: after a colocation the same node waits ten merge durations before the next one
    /// of that range; other ranges are not affected, and with a zero duration there is no wait.
    #[test]
    fn pd_773_colocation_of_a_range_pauses_for_ten_merge_durations() {
        let options = QueueOptions {
            merge_duration: secs(2),
            ..QueueOptions::default()
        };
        let mut tracker = Tracker::default();
        assert!(tracker.may_colocate(7, secs(100), &options));
        tracker.note_colocated(7, secs(100), &options);
        assert!(!tracker.may_colocate(7, secs(100), &options));
        assert!(!tracker.may_colocate(7, secs(119), &options));
        assert!(tracker.may_colocate(7, secs(120), &options));
        assert!(
            tracker.may_colocate(8, secs(101), &options),
            "another range"
        );
        // A later move forgets the pauses that ended.
        tracker.note_colocated(8, secs(121), &options);
        assert_eq!(tracker.colocated.len(), 1);
        let none = QueueOptions {
            merge_duration: Duration::ZERO,
            ..options
        };
        assert!(tracker.may_colocate(8, secs(121), &none));
    }

    #[test]
    fn tc_shd_002_merge_needs_both_ranges_small_and_cold_for_the_duration() {
        let o = options();
        let cold = Observed {
            qps: Some(10.0),
            cpu: None,
            hot_for: Duration::ZERO,
            cold_for: secs(60),
            cold_throughout: false,
        };
        let young = Observed {
            cold_for: secs(59),
            ..cold
        };
        let unknown = Observed { qps: None, ..cold };
        assert!(merge_due((10, &cold), (10, &cold), &o));
        assert!(!merge_due((10, &cold), (10, &young), &o));
        assert!(!merge_due((10, &young), (10, &cold), &o));
        assert!(!merge_due((10, &unknown), (10, &cold), &o));
        assert!(!merge_due((o.merge_max_bytes, &cold), (10, &cold), &o));
        // PD-590: a right range cold since its lease came here; never the left one.
        let arrived = Observed {
            cold_throughout: true,
            ..young
        };
        assert!(merge_due((10, &cold), (10, &arrived), &o));
        assert!(!merge_due((10, &arrived), (10, &cold), &o));
        assert!(!merge_due(
            (10, &cold),
            (
                10,
                &Observed {
                    qps: None,
                    ..arrived
                }
            ),
            &o
        ));
        // Together above max_range_bytes: the size rule would split them again.
        let tight = QueueOptions {
            max_range_bytes: 20,
            ..o.clone()
        };
        assert!(!merge_due((10, &cold), (10, &cold), &tight));
        assert!(merge_due((9, &cold), (10, &cold), &tight));
        let busy = Observed {
            qps: Some(95.0),
            ..cold
        };
        assert!(!merge_due((10, &busy), (10, &cold), &o), "combined 105 qps");
        let off = QueueOptions {
            merge_enabled: false,
            ..o
        };
        assert!(!merge_due((10, &cold), (10, &cold), &off));
    }

    #[test]
    fn pd_590_colocation_needs_both_small_and_the_right_range_cold_for_the_duration() {
        let o = options();
        let cold = Observed {
            qps: Some(10.0),
            cold_for: secs(60),
            ..Observed::default()
        };
        assert!(colocation_due(10, (10, &cold), &o));
        let arrived = Observed {
            cold_for: secs(1),
            cold_throughout: true,
            ..cold
        };
        assert!(
            !colocation_due(10, (10, &arrived), &o),
            "duration not seen here"
        );
        assert!(!colocation_due(o.merge_max_bytes, (10, &cold), &o));
        assert!(!colocation_due(10, (o.merge_max_bytes, &cold), &o));
        assert!(!colocation_due(
            10,
            (10, &Observed { qps: None, ..cold }),
            &o
        ));
        let off = QueueOptions {
            merge_enabled: false,
            ..o
        };
        assert!(!colocation_due(10, (10, &cold), &off));
    }

    #[test]
    fn pd_590_cold_throughout_means_cold_since_the_record_began() {
        let o = options();
        let mut t = Tracker::default();
        assert!(!t.observe(4, 0, secs(0), &o).cold_throughout, "no rate yet");
        let seen = t.observe(4, 10, secs(1), &o);
        assert!(seen.cold_throughout && seen.cold_for == secs(1));
        // One busy interval ends it for good.
        t.observe(4, 1000, secs(2), &o);
        let seen = t.observe(4, 1001, secs(3), &o);
        assert!(!seen.cold_throughout && seen.cold_for == secs(1));
    }

    #[test]
    fn tc_shd_002_cold_record_counts_from_the_first_cold_interval() {
        let o = options();
        let mut t = Tracker::default();
        t.observe(3, 0, secs(0), &o);
        let seen = t.observe(3, 10, secs(30), &o);
        assert_eq!(seen.cold_for, secs(30));
        let seen = t.observe(3, 20, secs(60), &o);
        assert_eq!(seen.cold_for, secs(60));
        // 100 qps over 10 s: not cold (above half of merge_qps).
        let seen = t.observe(3, 1020, secs(70), &o);
        assert_eq!(seen.cold_for, Duration::ZERO);
        t.retain(&[], &[]);
        assert_eq!(t.observe(3, 0, secs(80), &o), Observed::default());
    }

    /// Candidates of the tests: the first two bytes of a key (a "document" family of two-byte
    /// keys with suffixes).
    fn two_bytes(key: &[u8]) -> Option<Vec<u8>> {
        key.get(..2).map(<[u8]>::to_vec)
    }

    #[test]
    fn tc_shd_001_load_split_key_is_the_median_and_never_inside_a_key_family() {
        let samples: Vec<Vec<u8>> = (0u8..9).map(|i| vec![b'a', b'a' + i, b'C', i]).collect();
        let key = load_split_key(&samples, b"", b"", &two_bytes).unwrap();
        assert_eq!(key, b"ae".to_vec(), "median family, cut at its start");
        // Only split points strictly inside the range count.
        let right = load_split_key(&samples, b"ae", b"", &two_bytes);
        assert_eq!(right, Some(b"ah".to_vec()));
        let left = load_split_key(&samples, b"", b"ae", &two_bytes);
        assert_eq!(left, Some(b"ac".to_vec()));
        // Samples without a split point (system keys) do not move the median.
        let mut mixed = samples.clone();
        mixed.extend((0u8..20).map(|i| vec![0x02, i]));
        let only_user = |k: &[u8]| (k[0] == b'a').then(|| two_bytes(k)).flatten();
        assert_eq!(
            load_split_key(&mixed, b"", b"", &only_user),
            Some(b"ae".to_vec())
        );
        // A single hot document: every sample in one family, no split.
        let hot: Vec<Vec<u8>> = (0u8..9).map(|i| vec![b'h', b'h', b'C', i]).collect();
        assert_eq!(load_split_key(&hot, b"", b"", &two_bytes), None);
        assert_eq!(load_split_key(&[], b"", b"", &two_bytes), None);
        // No valid candidate near the median.
        assert_eq!(load_split_key(&samples, b"", b"", &|_| None), None);
    }

    #[test]
    fn tc_shd_001_size_estimate_and_median_follow_the_flushed_data() {
        use std::sync::Arc;

        use rustegon_sim_api::StdFileSystem;
        use rustegon_storage::{EngineOptions, WriteBatch};

        let dir = tempfile::tempdir().unwrap();
        let engine = LsmEngine::open(
            Arc::new(StdFileSystem),
            dir.path(),
            EngineOptions::default(),
        )
        .unwrap();
        let mut batch = WriteBatch::new();
        for i in 0u32..2000 {
            let [_, _, hi, lo] = i.to_be_bytes();
            let key = rustegon_mvcc::meta_key(&[b'k', hi, lo]);
            batch.put(&key, vec![7u8; 100]);
        }
        engine.write(&batch).unwrap();
        engine.flush().unwrap();
        let all = approximate_size(&engine, b"", b"");
        assert!(all > 10_000, "{all}");
        assert_eq!(approximate_size(&engine, b"z", b""), 0, "nothing at z");
        // One file overlapping half of the asked span: half of it counts.
        assert_eq!(approximate_size(&engine, b"k\x04", b""), all / 2);
        let median = size_median_key(&engine, b"", b"").unwrap().unwrap();
        // Key 1000 = [k, 3, 232]: the median within one mark (1/64 to 1/128 of the bytes).
        let at = u32::from(median[1]) * 256 + u32::from(median[2]);
        assert!((960..=1040).contains(&at), "median at key {at}");
        assert_eq!(size_median_key(&engine, b"z", b"").unwrap(), None);
    }
}
