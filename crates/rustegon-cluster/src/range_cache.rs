// SPDX-License-Identifier: Apache-2.0
// Copyright The Rustegon Authors

//! The range cache of a gateway (distributed-architecture.md §3 "Range addressing"; FR-SHD-001,
//! PD-442, PD-444): key → [`RangeDescriptor`], filled from meta1 reads ([`MetaReader`]).
//!
//! Entries are keyed by their range's end key, so the range holding a key is the first cached
//! entry ending past it, if that entry also starts at or below the key. Bounded LRU
//! ([`DEFAULT_RANGE_CACHE_ENTRIES`] by default). An entry is stale once a request routed with it
//! answers `RGN-3003` (`RangeKeyMismatch`): [`RangeCache::refresh`] drops it unless it is already
//! at least as new as the generation the error named, and reads meta1 again, at most
//! [`MAX_LOOKUP_HOPS`] reads per lookup (one level of meta now, meta2 later fits the bound),
//! the second one where range 1 is current ([`MetaReader::scan_meta_fresh`], PD-620). meta1 is
//! cluster data of range 1 (`crate::meta1`, PD-540 (d)): the reader reads this node's replica
//! of range 1 when it has one, range 1's leaseholder otherwise.
//!
//! This is the cluster side of the router (PD-444): [`RangeCache::range_for`] and
//! [`RangeCache::ranges_for`] are what `rustegon-txn`'s `RangeRouter` wraps. Thread safety: one
//! mutex over the cache, never held across a meta read.

use std::{
    collections::BTreeMap,
    ops::Bound::{Excluded, Unbounded},
    sync::{Arc, Mutex, PoisonError},
};

use rustegon_common::{Error, ErrorCode};
use rustegon_mvcc::ReplicaError;

use crate::range_desc::{KEYSPACE_END, MetaReader, RangeDescriptor};

/// Default capacity of the cache (distributed-architecture.md §3).
pub const DEFAULT_RANGE_CACHE_ENTRIES: usize = 1_000_000;
/// Most meta reads one lookup makes (distributed-architecture.md §3 "max 2 hops").
pub const MAX_LOOKUP_HOPS: usize = 2;

/// The cache key of a descriptor: its end key, the end of the key space sorting last.
fn end_key(d: &RangeDescriptor) -> Vec<u8> {
    if d.end.is_empty() {
        KEYSPACE_END.to_vec()
    } else {
        d.end.clone()
    }
}

#[derive(Default)]
struct Lru {
    /// End key → (descriptor, last use).
    entries: BTreeMap<Vec<u8>, (RangeDescriptor, u64)>,
    /// Last use → end key: the least recently used entry first.
    uses: BTreeMap<u64, Vec<u8>>,
    clock: u64,
}

impl Lru {
    fn touch(&mut self, end: &[u8]) {
        self.clock += 1;
        let clock = self.clock;
        if let Some((_, used)) = self.entries.get_mut(end) {
            self.uses.remove(used);
            *used = clock;
            self.uses.insert(clock, end.to_vec());
        }
    }

    fn remove(&mut self, end: &[u8]) {
        if let Some((_, used)) = self.entries.remove(end) {
            self.uses.remove(&used);
        }
    }

    /// The cached entry holding `key`.
    fn holding(&self, key: &[u8]) -> Option<&RangeDescriptor> {
        let (_, (d, _)) = self
            .entries
            .range::<[u8], _>((Excluded(key), Unbounded))
            .next()?;
        d.contains_key(key).then_some(d)
    }

    /// The cached entries overlapping `d`.
    fn overlapping(&self, d: &RangeDescriptor) -> Vec<(Vec<u8>, u64)> {
        self.entries
            .range::<[u8], _>((Excluded(d.start.as_slice()), Unbounded))
            .take_while(|(_, (o, _))| d.end.is_empty() || o.start < d.end)
            .map(|(end, (o, _))| (end.clone(), o.generation))
            .collect()
    }
}

/// The range cache (module docs).
pub struct RangeCache {
    meta: Arc<dyn MetaReader>,
    capacity: usize,
    lru: Mutex<Lru>,
}

impl std::fmt::Debug for RangeCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RangeCache")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// `RGN-3003`: no range descriptor could be found for `key`.
fn no_range(key: &[u8], why: &str) -> ReplicaError {
    ReplicaError::Log(
        Error::new(
            ErrorCode::RangeKeyMismatch,
            format!("no range descriptor for key {key:02x?}: {why}"),
        )
        .with_retryable(true),
    )
}

impl RangeCache {
    /// An empty cache of at most `capacity` entries (at least one) reading meta1 through `meta`.
    #[must_use]
    pub fn new(meta: Arc<dyn MetaReader>, capacity: usize) -> Self {
        Self {
            meta,
            capacity: capacity.max(1),
            lru: Mutex::new(Lru::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Lru> {
        // The cache holds no invariant a panicking holder could break halfway that a reader
        // would trust: entries are checked against the key on every hit.
        self.lru.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Number of cached descriptors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether nothing is cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The cached descriptor of the range holding `key`, without a meta read.
    #[must_use]
    pub fn cached(&self, key: &[u8]) -> Option<RangeDescriptor> {
        let mut lru = self.lock();
        let d = lru.holding(key)?.clone();
        lru.touch(&end_key(&d));
        Some(d)
    }

    /// Caches `d` (a meta read, or a descriptor an error returned), replacing the entries it
    /// overlaps, unless one of them is newer (a higher generation): then nothing changes. The
    /// least recently used entries go past the capacity.
    pub fn insert(&self, d: RangeDescriptor) {
        let mut lru = self.lock();
        let overlapping = lru.overlapping(&d);
        if overlapping.iter().any(|(_, g)| *g > d.generation) {
            return;
        }
        for (end, _) in &overlapping {
            lru.remove(end);
        }
        let end = end_key(&d);
        lru.entries.insert(end.clone(), (d, 0));
        lru.touch(&end);
        while lru.entries.len() > self.capacity {
            let Some((_, oldest)) = lru.uses.pop_first() else {
                break;
            };
            lru.entries.remove(&oldest);
        }
    }

    /// Drops the cached entry holding `key` if it is older than `generation` (any entry when
    /// `None`); returns whether one was dropped.
    pub fn invalidate(&self, key: &[u8], generation: Option<u64>) -> bool {
        let mut lru = self.lock();
        let Some(d) = lru.holding(key) else {
            return false;
        };
        if generation.is_some_and(|g| d.generation >= g) {
            return false;
        }
        let end = end_key(d);
        lru.remove(&end);
        true
    }

    /// One meta read: the descriptor of the range holding `key`; `fresh`: where range 1 is
    /// current ([`MetaReader::scan_meta_fresh`]).
    fn lookup(&self, key: &[u8], fresh: bool) -> Result<RangeDescriptor, ReplicaError> {
        let found = if fresh {
            self.meta.scan_meta_fresh(key, 1)?
        } else {
            self.meta.scan_meta(key, 1)?
        };
        match found.into_iter().next() {
            Some(d) if d.contains_key(key) => Ok(d),
            Some(d) => Err(no_range(
                key,
                &format!(
                    "the next meta entry is range {} from {:02x?}",
                    d.range_id, d.start
                ),
            )),
            None => Err(no_range(key, "past every meta entry")),
        }
    }

    /// The descriptor of the range holding the logical key `key`: from the cache, otherwise
    /// one meta read, then cached.
    ///
    /// # Errors
    /// `RGN-3003` (retryable) when meta1 has no range holding `key`; the meta reader's errors.
    pub fn range_for(&self, key: &[u8]) -> Result<RangeDescriptor, ReplicaError> {
        if let Some(d) = self.cached(key) {
            return Ok(d);
        }
        let d = self.lookup(key, false)?;
        self.insert(d.clone());
        Ok(d)
    }

    /// The descriptors of the ranges covering the span `[start, end)` (empty `end` = the end
    /// of the key space), in key order.
    ///
    /// # Errors
    /// As [`RangeCache::range_for`].
    pub fn ranges_for(
        &self,
        start: &[u8],
        end: &[u8],
    ) -> Result<Vec<RangeDescriptor>, ReplicaError> {
        let mut out = Vec::new();
        let mut key = start.to_vec();
        loop {
            let d = self.range_for(&key)?;
            let last = d.end.is_empty() || (!end.is_empty() && d.end.as_slice() >= end);
            key.clone_from(&d.end);
            out.push(d);
            if last {
                return Ok(out);
            }
        }
    }

    /// After a request routed with the cached entry of `key` answered `RGN-3003`: drops it
    /// unless it is at least as new as `generation` (the error's, when it named one), then
    /// reads meta1 again until the descriptor is that new, at most [`MAX_LOOKUP_HOPS`] reads
    /// (a meta replica may lag the error's), the second on range 1's leaseholder.
    ///
    /// # Errors
    /// `RGN-3003` (retryable) when meta1 still shows an older generation after the last read;
    /// as [`RangeCache::range_for`].
    pub fn refresh(
        &self,
        key: &[u8],
        generation: Option<u64>,
    ) -> Result<RangeDescriptor, ReplicaError> {
        if !self.invalidate(key, generation)
            && let Some(d) = self.cached(key)
        {
            // Already refreshed (by a concurrent request) to at least that generation.
            return Ok(d);
        }
        let wanted = generation.unwrap_or(0);
        let mut last = None;
        for hop in 0..MAX_LOOKUP_HOPS {
            // The first read may come from a replica of range 1 that lags (a local follower);
            // the next one from range 1's leaseholder (PD-620).
            let d = self.lookup(key, hop > 0)?;
            if d.generation >= wanted {
                self.insert(d.clone());
                return Ok(d);
            }
            last = Some(d.generation);
        }
        Err(no_range(
            key,
            &format!("meta1 shows generation {last:?}, the range is at {wanted} at least"),
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::range_desc::{meta1_key, pre_split};

    /// meta1 in memory, counting reads.
    #[derive(Default)]
    struct Meta {
        entries: Mutex<BTreeMap<Vec<u8>, RangeDescriptor>>,
        reads: AtomicUsize,
    }

    impl Meta {
        fn set(&self, ranges: &[RangeDescriptor]) {
            let mut entries = self.entries.lock().unwrap();
            entries.clear();
            for d in ranges {
                entries.insert(meta1_key(&d.end), d.clone());
            }
        }

        fn reads(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
    }

    impl MetaReader for Meta {
        fn scan_meta(
            &self,
            key: &[u8],
            limit: usize,
        ) -> Result<Vec<RangeDescriptor>, ReplicaError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .entries
                .lock()
                .unwrap()
                .values()
                .filter(|d| d.end.is_empty() || d.end.as_slice() > key)
                .take(limit)
                .cloned()
                .collect())
        }
    }

    /// A local replica of range 1 that lags (`stale`) and range 1's leaseholder (`fresh`).
    struct Lagging {
        stale: Meta,
        fresh: Meta,
    }

    impl MetaReader for Lagging {
        fn scan_meta(
            &self,
            key: &[u8],
            limit: usize,
        ) -> Result<Vec<RangeDescriptor>, ReplicaError> {
            self.stale.scan_meta(key, limit)
        }

        fn scan_meta_fresh(
            &self,
            key: &[u8],
            limit: usize,
        ) -> Result<Vec<RangeDescriptor>, ReplicaError> {
            self.fresh.scan_meta(key, limit)
        }
    }

    /// PD-620: after `RGN-3003`, a local replica of range 1 still behind the split is read
    /// once, then range 1's leaseholder; a plain lookup stays on the fast path.
    #[test]
    fn pd_540_refresh_reads_range_1_leaseholder_when_the_local_replica_lags() {
        let ranges = pre_split(&[db(2), db(5)]).unwrap();
        let mut left = RangeDescriptor::bounded(2, db(2), db(3));
        let mut right = RangeDescriptor::bounded(9, db(3), db(5));
        left.generation = 2;
        right.generation = 2;
        let meta = Arc::new(Lagging {
            stale: Meta::default(),
            fresh: Meta::default(),
        });
        meta.stale.set(&ranges);
        meta.fresh
            .set(&[ranges[0].clone(), left, right.clone(), ranges[2].clone()]);
        let cache = RangeCache::new(meta.clone(), 16);
        assert_eq!(cache.range_for(&db(4)).unwrap().range_id, 2);
        assert_eq!((meta.stale.reads(), meta.fresh.reads()), (1, 0));
        assert_eq!(cache.refresh(&db(4), Some(2)).unwrap(), right);
        assert_eq!((meta.stale.reads(), meta.fresh.reads()), (2, 1));
    }

    fn db(id: u8) -> Vec<u8> {
        vec![0x03, 0, 0, 0, 0, id]
    }

    fn setup(capacity: usize) -> (Arc<Meta>, RangeCache, Vec<RangeDescriptor>) {
        let ranges = pre_split(&[db(2), db(5), db(8)]).unwrap();
        let meta = Arc::new(Meta::default());
        meta.set(&ranges);
        let cache = RangeCache::new(meta.clone(), capacity);
        (meta, cache, ranges)
    }

    #[test]
    fn fr_shd_001_cache_hit_miss_and_boundaries() {
        let (meta, cache, ranges) = setup(16);
        for (key, id) in [
            (vec![0x02, b'd'], 1),
            ([db(1), vec![0xFF; 8]].concat(), 1),
            (db(2), 2),
            ([db(2), vec![0]].concat(), 2),
            ([db(4), vec![0xFF]].concat(), 2),
            (db(5), 3),
            (db(8), 4),
            (vec![0x03, 0xFF], 4),
        ] {
            assert_eq!(cache.range_for(&key).unwrap().range_id, id, "{key:02x?}");
        }
        assert_eq!(meta.reads(), 4, "one miss per range, hits after");
        assert_eq!(cache.len(), 4);
        // Spans: end exclusive, empty end to the end of the key space.
        let ids = |start: &[u8], end: &[u8]| -> Vec<u64> {
            cache
                .ranges_for(start, end)
                .unwrap()
                .iter()
                .map(|d| d.range_id)
                .collect()
        };
        assert_eq!(ids(&db(2), &db(5)), [2]);
        assert_eq!(ids(&db(1), &[db(5), vec![0]].concat()), [1, 2, 3]);
        assert_eq!(ids(&[], &[]), [1, 2, 3, 4]);
        assert_eq!(ids(&db(9), &[]), [4]);
        assert_eq!(meta.reads(), 4);
        assert_eq!(cache.cached(&db(5)), Some(ranges[2].clone()));
    }

    #[test]
    fn fr_shd_001_cache_evicts_the_least_recently_used() {
        let (meta, cache, _) = setup(2);
        cache.range_for(&db(1)).unwrap();
        cache.range_for(&db(2)).unwrap();
        cache.range_for(&db(1)).unwrap(); // range 1 used last
        cache.range_for(&db(5)).unwrap(); // evicts range 2
        assert_eq!(cache.len(), 2);
        assert!(cache.cached(&db(2)).is_none());
        assert!(cache.cached(&db(1)).is_some() && cache.cached(&db(5)).is_some());
        assert_eq!(meta.reads(), 3);
        cache.range_for(&db(2)).unwrap();
        assert_eq!(meta.reads(), 4, "a miss again once evicted");
        assert_eq!(RangeCache::new(meta, 0).capacity, 1);
    }

    #[test]
    fn fr_shd_001_stale_entry_is_refreshed_after_a_mismatch() {
        let (meta, cache, ranges) = setup(16);
        assert_eq!(cache.range_for(&db(3)).unwrap(), ranges[1]);
        // Range 2 = [db2, db5) splits at db3 (generation 2 on both sides).
        let mut left = RangeDescriptor::bounded(2, db(2), db(3));
        let mut right = RangeDescriptor::bounded(9, db(3), db(5));
        left.generation = 2;
        right.generation = 2;
        meta.set(&[
            ranges[0].clone(),
            left.clone(),
            right.clone(),
            ranges[2].clone(),
            ranges[3].clone(),
        ]);
        // The stale entry still answers until a request fails with it.
        assert_eq!(cache.range_for(&db(3)).unwrap().range_id, 2);
        // An error naming a generation the cached entry already has keeps it.
        assert!(!cache.invalidate(&db(3), Some(1)));
        assert_eq!(cache.refresh(&db(3), Some(2)).unwrap(), right);
        assert_eq!(cache.range_for(&db(3)).unwrap(), right);
        assert_eq!(cache.range_for(&db(2)).unwrap(), left);
        // An older descriptor never replaces a newer one.
        cache.insert(ranges[1].clone());
        assert_eq!(cache.cached(&db(3)), Some(right.clone()));
        // A concurrent refresh already done: no meta read.
        let reads = meta.reads();
        assert_eq!(cache.refresh(&db(3), Some(2)).unwrap(), right);
        assert_eq!(meta.reads(), reads);
        // meta1 lagging behind the error: at most two reads, then RGN-3003.
        let err = cache.refresh(&db(3), Some(5)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::RangeKeyMismatch);
        assert_eq!(meta.reads(), reads + MAX_LOOKUP_HOPS);
        // A key no meta entry holds.
        meta.set(&[left]);
        let err = cache.range_for(&db(7)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::RangeKeyMismatch);
    }
}
